use std::env;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;
use sha2::{Sha256, Digest};
use serde::{Serialize, Deserialize};

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum ScanMessage {
    Scanning {
        file: String,
        progress: f32,
    },
    ThreatFound {
        file: String,
        hash: String,
        entropy: f32,
        score: u8,
        reason: String,
    },
    Complete {
        total_files: usize,
        threats_found: usize,
        elapsed_ms: u128,
    },
    Error {
        message: String,
    },
}

fn calculate_entropy(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &byte in data {
        counts[byte as usize] += 1;
    }
    let len = data.len() as f32;
    let mut entropy = 0.0;
    for &count in &counts {
        if count > 0 {
            let p = count as f32 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let scan_path = match args.iter().position(|r| r == "--scan") {
        Some(idx) if idx + 1 < args.len() => &args[idx + 1],
        _ => {
            let err = ScanMessage::Error {
                message: "Uso: antivirus-engine --scan <PATH>".to_string(),
            };
            println!("{}", serde_json::to_string(&err).unwrap());
            return;
        }
    };

    let target_dir = Path::new(scan_path);
    if !target_dir.exists() {
        let err = ScanMessage::Error {
            message: format!("La ruta especificada no existe: {}", scan_path),
        };
        println!("{}", serde_json::to_string(&err).unwrap());
        return;
    }

    let start_time = Instant::now();
    let mut files = Vec::new();
    
    // Recolectar archivos recursivamente
    let mut dirs_to_visit = vec![target_dir.to_path_buf()];
    while let Some(dir) = dirs_to_visit.pop() {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    dirs_to_visit.push(path);
                } else if path.is_file() {
                    files.push(path);
                }
            }
        }
    }

    let total_files = files.len();
    if total_files == 0 {
        let cmp = ScanMessage::Complete {
            total_files: 0,
            threats_found: 0,
            elapsed_ms: start_time.elapsed().as_millis(),
        };
        println!("{}", serde_json::to_string(&cmp).unwrap());
        return;
    }

    // Compartir la lista de archivos de manera segura entre hilos
    let files_queue = Arc::new(Mutex::new(files));
    let (tx, rx) = mpsc::channel();
    
    let num_threads = 4;
    let mut handles = Vec::new();

    for _ in 0..num_threads {
        let queue = Arc::clone(&files_queue);
        let tx_clone = tx.clone();
        
        handles.push(thread::spawn(move || {
            loop {
                // Obtener el siguiente archivo de la cola
                let next_file = {
                    let mut lock = queue.lock().unwrap();
                    lock.pop()
                };
                
                let path = match next_file {
                    Some(p) => p,
                    None => break, // No hay más archivos
                };

                // Escaneo del archivo
                if let Ok(mut file) = File::open(&path) {
                    let mut buffer = Vec::new();
                    if file.read_to_end(&mut buffer).is_ok() {
                        let entropy = calculate_entropy(&buffer);
                        
                        // Heurísticas básicas de escaneo
                        let mut score = 0;
                        let mut reasons = Vec::new();
                        
                        let ext = path.extension()
                            .and_then(|e| e.to_str())
                            .unwrap_or("")
                            .to_lowercase();
                            
                        if ext == "exe" || ext == "bat" || ext == "vbs" || ext == "dll" {
                            score += 30;
                            reasons.push("File is an executable binary or script.");
                        }
                        
                        if entropy > 7.5 {
                            score += 45;
                            reasons.push("Very high entropy, suggesting packed/encrypted content.");
                        }
                        
                        let filename_lower = path.file_name()
                            .and_then(|f| f.to_str())
                            .unwrap_or("")
                            .to_lowercase();
                            
                        if filename_lower.contains("virus") || filename_lower.contains("malware") || filename_lower.contains("eicar") {
                            score = 99;
                            reasons.push("File name matches known signature patterns.");
                        }

                        let hash_str = {
                            let mut hasher = Sha256::new();
                            hasher.update(&buffer);
                            hex::encode(hasher.finalize())
                        };

                        let _ = tx_clone.send((path, hash_str, entropy, score, reasons));
                    }
                }
            }
        }));
    }

    // Eliminar el transmisor original para que rx sepa cuándo terminaron todos los clones
    drop(tx);

    let mut threats_found = 0;
    let mut files_scanned = 0;

    // Escuchar resultados en el hilo principal
    while let Ok((path, hash, entropy, score, reasons)) = rx.recv() {
        files_scanned += 1;
        let progress = (files_scanned as f32 / total_files as f32) * 100.0;
        
        let path_str = path.to_string_lossy().to_string();
        
        // Reportar progreso
        let prog_msg = ScanMessage::Scanning {
            file: path_str.clone(),
            progress,
        };
        println!("{}", serde_json::to_string(&prog_msg).unwrap());

        // Reportar amenaza si excede el puntaje
        if score >= 50 {
            threats_found += 1;
            let threat_msg = ScanMessage::ThreatFound {
                file: path_str,
                hash,
                entropy,
                score,
                reason: reasons.join(" "),
            };
            println!("{}", serde_json::to_string(&threat_msg).unwrap());
        }
    }

    for handle in handles {
        let _ = handle.join();
    }

    let elapsed = start_time.elapsed().as_millis();
    let cmp = ScanMessage::Complete {
        total_files: files_scanned,
        threats_found,
        elapsed_ms: elapsed,
    };
    println!("{}", serde_json::to_string(&cmp).unwrap());
}
