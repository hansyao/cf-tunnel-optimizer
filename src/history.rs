use crate::{Result, now, sample::Sample};
use std::{
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

const DAY: u64 = 86400;

pub fn writer(dir: &Path) -> Result<File> {
    fs::create_dir_all(dir)?;
    let f = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(dir.join("writer.lock"))?;
    f.try_lock()
        .map_err(|_| "another collector owns this state directory")?;
    Ok(f)
}

pub fn append(dir: &Path, s: &Sample) -> Result<()> {
    append_row(dir, "samples", s.ts, &s.json())
}

pub fn append_row(dir: &Path, kind: &str, ts: u64, row: &str) -> Result<()> {
    let day = ts / DAY;
    let prefix = format!("{kind}-");
    let path = dir.join(format!("{prefix}{day}.jsonl"));
    if !path.exists() {
        for f in fs::read_dir(dir)? {
            let f = f?;
            if let Some(n) = f
                .file_name()
                .to_str()
                .and_then(|p| p.strip_prefix(&prefix))
                .and_then(|p| p.strip_suffix(".jsonl"))
                .and_then(|p| p.parse::<u64>().ok())
                && n < day.saturating_sub(30)
            {
                fs::remove_file(f.path())?
            }
        }
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(format!("{row}\n").as_bytes())?;
    Ok(())
}

pub fn visit(dir: &Path, hours: u64, mut accept: impl FnMut(Sample)) -> Result<u64> {
    let end = now();
    let start = end.saturating_sub(hours * 3600);
    let mut skipped = 0;
    for day in start / DAY..=end / DAY {
        let f = match File::open(dir.join(format!("samples-{day}.jsonl"))) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        for line in BufReader::new(f).lines() {
            let line = line?;
            match Sample::read(&line) {
                Ok(s) if s.ts >= start && s.ts <= end => accept(s),
                Ok(_) => (),
                Err(_) => skipped += 1,
            }
        }
    }
    Ok(skipped)
}
