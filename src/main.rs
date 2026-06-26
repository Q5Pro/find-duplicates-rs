//! find-duplicates-rs: Bir klasör ağacındaki tekrarlanan (birebir aynı
//! içerikli) dosyaları bulan hızlı bir araç. İki kademeli strateji
//! kullanır: önce dosya boyutuna göre gruplama (farklı boyuttaki
//! dosyalar asla tekrar olamaz, ucuz bir eleme), sonra sadece boyutu
//! eşleşen dosyaların SHA-256 hash'ini hesaplayıp gerçek içerik
//! eşitliğini doğrular. Hash hesaplamaları, çoklu thread ile paralel
//! yapılır (Rust'ın iş parçacığı güvenliği sayesinde, harici bağımlılık
//! gerekmeden).
//!
//! Kullanım:
//!     find-duplicates-rs ./klasör
//!     find-duplicates-rs ./klasör --min-size 1KB
//!     find-duplicates-rs ./klasör --delete-duplicates    # her grupta ilkini tut, gerisini sil

use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::process;
use std::sync::{Arc, Mutex};
use std::thread;

// --- SHA-256, sıfırdan implementasyon (harici crate kullanılmaz) ---

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

fn sha256(input: &[u8]) -> String {
    let mut h = H0;
    let msg = pad_message(input);

    for chunk in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }

        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g; g = f; f = e; e = d.wrapping_add(temp1);
            d = c; c = b; b = a; a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c); h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e); h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g); h[7] = h[7].wrapping_add(hh);
    }

    h.iter().map(|v| format!("{:08x}", v)).collect()
}

fn pad_message(input: &[u8]) -> Vec<u8> {
    let mut msg = input.to_vec();
    let original_len_bits = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&original_len_bits.to_be_bytes());
    msg
}

fn hash_file(path: &PathBuf) -> std::io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut contents = Vec::new();
    file.read_to_end(&mut contents)?;
    Ok(sha256(&contents))
}

// --- Dosya tarama ---

fn collect_files(dir: &PathBuf, min_size: u64, files: &mut Vec<(PathBuf, u64)>) {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if name == ".git" || name == "node_modules" || name == "target" {
                    continue;
                }
            }
            collect_files(&path, min_size, files);
        } else if let Ok(metadata) = entry.metadata() {
            let size = metadata.len();
            if size >= min_size {
                files.push((path, size));
            }
        }
    }
}

fn group_by_size(files: Vec<(PathBuf, u64)>) -> HashMap<u64, Vec<PathBuf>> {
    let mut groups: HashMap<u64, Vec<PathBuf>> = HashMap::new();
    for (path, size) in files {
        groups.entry(size).or_default().push(path);
    }
    groups
}

/// Boyutu eşleşen dosya gruplarını paralel olarak hash'ler. Her
/// thread, kendi grubunu işler; sonuçlar bir Mutex korumalı vektöre
/// toplanır.
fn hash_candidates_parallel(candidates: Vec<Vec<PathBuf>>) -> Vec<(String, PathBuf)> {
    let results = Arc::new(Mutex::new(Vec::new()));
    let num_threads = thread::available_parallelism().map(|n| n.get()).unwrap_or(4);

    let chunks: Vec<Vec<Vec<PathBuf>>> = {
        let mut chunked = vec![Vec::new(); num_threads];
        for (i, group) in candidates.into_iter().enumerate() {
            chunked[i % num_threads].push(group);
        }
        chunked
    };

    let mut handles = Vec::new();
    for chunk in chunks {
        let results = Arc::clone(&results);
        let handle = thread::spawn(move || {
            let mut local_results = Vec::new();
            for group in chunk {
                for path in group {
                    if let Ok(hash) = hash_file(&path) {
                        local_results.push((hash, path));
                    }
                }
            }
            results.lock().unwrap().extend(local_results);
        });
        handles.push(handle);
    }

    for handle in handles {
        handle.join().unwrap();
    }

    Arc::try_unwrap(results).unwrap().into_inner().unwrap()
}

fn parse_size(s: &str) -> Result<u64, String> {
    let s = s.trim().to_uppercase();
    let multipliers = [("GB", 1024u64.pow(3)), ("MB", 1024u64.pow(2)), ("KB", 1024), ("B", 1)];

    for (suffix, mult) in multipliers {
        if let Some(num_part) = s.strip_suffix(suffix) {
            return num_part.trim().parse::<f64>()
                .map(|n| (n * mult as f64) as u64)
                .map_err(|_| format!("geçersiz sayı: {}", num_part));
        }
    }

    s.parse::<u64>().map_err(|_| format!("geçersiz boyut formatı: {}", s))
}

fn format_size(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.1}GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if bytes >= 1024 * 1024 {
        format!("{:.1}MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1}KB", bytes as f64 / 1024.0)
    } else {
        format!("{}B", bytes)
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();

    let mut root_dir: Option<String> = None;
    let mut min_size: u64 = 0;
    let mut delete_duplicates = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--min-size" => {
                if let Some(s) = args.get(i + 1) {
                    min_size = parse_size(s).unwrap_or_else(|e| {
                        eprintln!("Hata: --min-size geçersiz: {}", e);
                        process::exit(1);
                    });
                    i += 1;
                }
            }
            "--delete-duplicates" => delete_duplicates = true,
            "--help" | "-h" => {
                println!("find-duplicates-rs — hızlı, paralel tekrarlanan dosya bulucu\n");
                println!("Kullanım:");
                println!("  find-duplicates-rs <klasör> [--min-size <boyut>] [--delete-duplicates]");
                return;
            }
            other => {
                if root_dir.is_none() {
                    root_dir = Some(other.to_string());
                }
            }
        }
        i += 1;
    }

    let root_dir = root_dir.unwrap_or_else(|| {
        eprintln!("Hata: Bir klasör belirtmelisiniz.");
        process::exit(1);
    });

    let root_path = PathBuf::from(&root_dir);
    if !root_path.is_dir() {
        eprintln!("Hata: '{}' bir klasör değil.", root_dir);
        process::exit(1);
    }

    println!("🔍 find-duplicates-rs — '{}' taranıyor...\n", root_dir);

    let mut all_files = Vec::new();
    collect_files(&root_path, min_size, &mut all_files);
    println!("Taranan dosya sayısı: {}", all_files.len());

    let size_groups = group_by_size(all_files);

    // Sadece aynı boyutta birden fazla dosya olan grupları aday olarak al
    let candidates: Vec<Vec<PathBuf>> = size_groups
        .into_iter()
        .filter(|(_, paths)| paths.len() > 1)
        .map(|(_, paths)| paths)
        .collect();

    let total_candidates: usize = candidates.iter().map(|g| g.len()).sum();
    println!("Boyut eşleşen aday dosya sayısı: {} (hash hesaplanacak)\n", total_candidates);

    let hashed = hash_candidates_parallel(candidates);

    let mut hash_groups: HashMap<String, Vec<PathBuf>> = HashMap::new();
    for (hash, path) in hashed {
        hash_groups.entry(hash).or_default().push(path);
    }

    let duplicate_groups: Vec<(String, Vec<PathBuf>)> = hash_groups
        .into_iter()
        .filter(|(_, paths)| paths.len() > 1)
        .collect();

    if duplicate_groups.is_empty() {
        println!("✓ Hiçbir tekrarlanan dosya bulunamadı.");
        return;
    }

    let mut total_wasted: u64 = 0;
    println!("⚠ {} grup tekrarlanan dosya bulundu:\n", duplicate_groups.len());

    for (hash, paths) in &duplicate_groups {
        let size = fs::metadata(&paths[0]).map(|m| m.len()).unwrap_or(0);
        let wasted = size * (paths.len() as u64 - 1);
        total_wasted += wasted;

        println!("Hash: {}... ({} kopya, her biri {})", &hash[..12], paths.len(), format_size(size));
        for (i, path) in paths.iter().enumerate() {
            let marker = if i == 0 { "[korunacak]" } else { "[kopya]" };
            println!("  {} {}", marker, path.display());
        }

        if delete_duplicates {
            for path in &paths[1..] {
                match fs::remove_file(path) {
                    Ok(_) => println!("  ✓ silindi: {}", path.display()),
                    Err(e) => println!("  ✗ silinemedi: {} ({})", path.display(), e),
                }
            }
        }
        println!();
    }

    println!("Toplam boşa harcanan alan: {}", format_size(total_wasted));
    if !delete_duplicates {
        println!("\n(Kopyaları silmek için --delete-duplicates ekleyin)");
    }
}
