#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::{
        fs,
        io::{self, Write},
        os::unix::fs::OpenOptionsExt,
        path::{Path, PathBuf},
        process::Command,
    };

    let mut args = std::env::args_os().skip(1);
    let mut webkit = false;
    let mut profile = None;
    let mut path = None;
    let usage =
        "Usage: wb-chat_login [--chromium|--webkit] [--profile <name>] [session.wb-session]";
    while let Some(argument) = args.next() {
        match argument.to_str() {
            Some("--webkit") => webkit = true,
            Some("--chromium") => webkit = false,
            Some("--profile") if profile.is_none() => {
                profile = Some(args.next().ok_or(usage)?);
            }
            Some(argument) if argument.starts_with('-') => return Err(usage.into()),
            _ if path.is_none() => path = Some(PathBuf::from(argument)),
            _ => return Err(usage.into()),
        }
    }
    let path = path.unwrap_or_else(|| PathBuf::from("session.wb-session"));
    let mut command = Command::new("/usr/bin/python3");
    command.arg("-c");
    if webkit {
        if profile.is_some() {
            return Err("--profile requires Chromium".into());
        }
        command.arg(include_str!("webview.py"));
    } else {
        // A named profile can be reused even when the session file is moved.
        let name = profile.or_else(|| path.file_stem().map(|name| name.to_os_string()));
        let name = name
            .as_deref()
            .and_then(|name| name.to_str())
            .ok_or(usage)?;
        let state = std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|home| Path::new(&home).join(".local/state")))
            .ok_or("Cannot determine the Chromium profile directory")?;
        command
            .arg(include_str!("chromium.py"))
            .arg(state)
            .arg(name);
    }
    let output = command.stderr(std::process::Stdio::inherit()).output()?;
    if !output.status.success() {
        return Err("WB Chat WebView failed".into());
    }
    if output.stdout.is_empty() {
        return Err("WB Chat authorization was closed without saving".into());
    }
    wb_chat::session_base64(&output.stdout)?;
    let temp_path = path.with_file_name(format!(".wb-session-{}", uuid::Uuid::new_v4()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp_path)?;
    let result: io::Result<()> = (|| {
        file.write_all(&output.stdout)?;
        file.sync_all()?;
        fs::rename(&temp_path, &path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result?;
    eprintln!("Сессия ВБ Чата сохранена.");
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("The WB Chat login WebView currently requires Linux and WebKitGTK 4.1.");
    std::process::exit(1);
}
