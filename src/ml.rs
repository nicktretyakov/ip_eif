use num_traits::Float;
use rand::seq::SliceRandom;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs;
use std::io::{BufReader, BufWriter};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

pub fn c_factor<T: Float>(n: usize) -> T {
    if n <= 1 {
        return T::zero();
    }
    if n == 2 {
        return T::one();
    }
    let n_f = T::from(n).unwrap();
    let two = T::from(2.0).unwrap();
    let euler_mascheroni = T::from(0.5772156649).unwrap();
    let h = (n_f - T::one()).ln() + euler_mascheroni;
    two * h - (two * (n_f - T::one()) / n_f)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum Node {
    External {
        size: usize,
    },
    Internal {
        normal: Vec<f64>,
        intercept: Vec<f64>,
        left: Box<Node>,
        right: Box<Node>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ExtendedIsolationTree {
    root: Node,
    height_limit: usize,
}

impl ExtendedIsolationTree {
    fn fit<R: Rng>(data: &[Vec<f64>], height_limit: usize, rng: &mut R) -> Self {
        let root = Self::build_node(data, 0, height_limit, rng);
        Self { root, height_limit }
    }

    fn build_node<R: Rng>(
        data: &[Vec<f64>],
        current_height: usize,
        height_limit: usize,
        rng: &mut R,
    ) -> Node {
        let n = data.len();
        if current_height >= height_limit || n <= 1 {
            return Node::External { size: n };
        }

        let dim = data[0].len();
        let mut mins = vec![f64::INFINITY; dim];
        let mut maxs = vec![f64::NEG_INFINITY; dim];
        for row in data {
            for j in 0..dim {
                if row[j] < mins[j] {
                    mins[j] = row[j];
                }
                if row[j] > maxs[j] {
                    maxs[j] = row[j];
                }
            }
        }

        let all_equal = (0..dim).all(|j| (maxs[j] - mins[j]).abs() < 1e-12);
        if all_equal {
            return Node::External { size: n };
        }

        let mut normal = Vec::with_capacity(dim);
        for j in 0..dim {
            if (maxs[j] - mins[j]).abs() < 1e-12 {
                normal.push(0.0);
            } else {
                let u1: f64 = rng.gen_range(1e-10..1.0);
                let u2: f64 = rng.gen_range(0.0..std::f64::consts::TAU);
                let z = (-2.0 * u1.ln()).sqrt() * u2.cos();
                normal.push(z);
            }
        }

        let mut intercept = Vec::with_capacity(dim);
        for j in 0..dim {
            if (maxs[j] - mins[j]).abs() < 1e-12 {
                intercept.push(mins[j]);
            } else {
                intercept.push(rng.gen_range(mins[j]..=maxs[j]));
            }
        }

        let mut left_data = Vec::new();
        let mut right_data = Vec::new();

        for row in data {
            let dot: f64 = row
                .iter()
                .zip(intercept.iter())
                .zip(normal.iter())
                .map(|((&x, &p), &n_val)| (x - p) * n_val)
                .sum();

            if dot <= 0.0 {
                left_data.push(row.clone());
            } else {
                right_data.push(row.clone());
            }
        }

        if left_data.is_empty() || right_data.is_empty() {
            return Node::External { size: n };
        }

        Node::Internal {
            normal,
            intercept,
            left: Box::new(Self::build_node(&left_data, current_height + 1, height_limit, rng)),
            right: Box::new(Self::build_node(&right_data, current_height + 1, height_limit, rng)),
        }
    }

    fn path_length(&self, x: &[f64]) -> f64 {
        Self::traverse(&self.root, x, 0)
    }

    fn traverse(node: &Node, x: &[f64], current_height: usize) -> f64 {
        match node {
            Node::External { size } => (current_height as f64) + c_factor::<f64>(*size),
            Node::Internal {
                normal,
                intercept,
                left,
                right,
            } => {
                let dot: f64 = x
                    .iter()
                    .zip(intercept.iter())
                    .zip(normal.iter())
                    .map(|((&xi, &pi), &ni)| (xi - pi) * ni)
                    .sum();

                if dot <= 0.0 {
                    Self::traverse(left, x, current_height + 1)
                } else {
                    Self::traverse(right, x, current_height + 1)
                }
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomIsolationForest {
    trees: Vec<ExtendedIsolationTree>,
    subsample_size: usize,
    c_norm: f64,
}

impl CustomIsolationForest {
    pub fn fit<R: Rng>(
        data: &[Vec<f64>],
        num_trees: usize,
        subsample_size: usize,
        rng: &mut R,
    ) -> Self {
        assert!(!data.is_empty(), "Обучающая выборка не может быть пустой");
        let actual_subsample = subsample_size.min(data.len());
        let height_limit = (actual_subsample as f64).log2().ceil() as usize;

        let mut indices: Vec<usize> = (0..data.len()).collect();
        let mut trees = Vec::with_capacity(num_trees);

        for _ in 0..num_trees {
            indices.shuffle(rng);
            let sample: Vec<Vec<f64>> = indices[..actual_subsample]
                .iter()
                .map(|&idx| data[idx].clone())
                .collect();

            trees.push(ExtendedIsolationTree::fit(&sample, height_limit, rng));
        }

        Self {
            trees,
            subsample_size: actual_subsample,
            c_norm: c_factor::<f64>(actual_subsample),
        }
    }

    pub fn anomaly_score(&self, x: &[f64]) -> f64 {
        if self.trees.is_empty() || self.c_norm == 0.0 {
            return 0.5;
        }
        let avg_path: f64 = self.trees.iter().map(|t| t.path_length(x)).sum::<f64>()
            / (self.trees.len() as f64);

        2.0_f64.powf(-avg_path / self.c_norm)
    }

    pub fn save_to_disk<P: AsRef<Path>>(&self, path: P) -> std::io::Result<()> {
        let path = path.as_ref();
        let tmp_path = path.with_extension("tmp");
        let file = fs::File::create(&tmp_path)?;
        let writer = BufWriter::new(file);
        serde_json::to_writer(writer, self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        fs::rename(&tmp_path, path)?;
        Ok(())
    }

    pub fn load_from_disk<P: AsRef<Path>>(path: P) -> std::io::Result<Self> {
        let file = fs::File::open(path)?;
        let reader = BufReader::new(file);
        serde_json::from_reader(reader)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }
}

pub struct HotReloadForest {
    current_model: RwLock<Arc<CustomIsolationForest>>,
    traffic_buffer: Mutex<VecDeque<Vec<f64>>>,
    max_buffer_size: usize,
    retrain_threshold: usize,
    model_path: PathBuf,
    num_trees: usize,
    subsample_size: usize,
}

impl HotReloadForest {
    pub fn new(
        initial_model: CustomIsolationForest,
        seed_data: Vec<Vec<f64>>,
        model_path: PathBuf,
        max_buffer_size: usize,
        retrain_threshold: usize,
        num_trees: usize,
        subsample_size: usize,
    ) -> Self {
        let mut buf = VecDeque::with_capacity(max_buffer_size);
        for row in seed_data.into_iter().take(max_buffer_size) {
            buf.push_back(row);
        }
        Self {
            current_model: RwLock::new(Arc::new(initial_model)),
            traffic_buffer: Mutex::new(buf),
            max_buffer_size,
            retrain_threshold,
            model_path,
            num_trees,
            subsample_size,
        }
    }

    pub fn score(&self, features: &[f64]) -> f64 {
        let model = self.current_model.read().unwrap();
        model.anomaly_score(features)
    }

    pub fn record_normal_sample(&self, features: Vec<f64>, new_samples_counter: &mut usize) -> bool {
        let mut buf = self.traffic_buffer.lock().unwrap();
        if buf.len() >= self.max_buffer_size {
            buf.pop_front();
        }
        buf.push_back(features);
        *new_samples_counter += 1;

        if *new_samples_counter >= self.retrain_threshold {
            *new_samples_counter = 0;
            true
        } else {
            false
        }
    }

    pub fn retrain_and_swap(&self) -> std::io::Result<()> {
        let snapshot: Vec<Vec<f64>> = {
            let buf = self.traffic_buffer.lock().unwrap();
            buf.iter().cloned().collect()
        };

        if snapshot.len() < self.subsample_size {
            return Ok(());
        }

        let mut rng = rand::thread_rng();
        let new_forest = CustomIsolationForest::fit(
            &snapshot,
            self.num_trees,
            self.subsample_size,
            &mut rng,
        );

        new_forest.save_to_disk(&self.model_path)?;

        let mut writer = self.current_model.write().unwrap();
        *writer = Arc::new(new_forest);
        Ok(())
    }
}
