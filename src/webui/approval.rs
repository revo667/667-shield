//! Local HTML is public to processes on this machine. Bind consent to one
//! exact request and require proof from a separate elevated process.
use super::*;
use anyhow::{ensure, Result};
use std::path::PathBuf;

pub struct Pending {
    id: String,
    path: String,
    body: Value,
    start: Instant,
    file: PathBuf,
}

impl Drop for Pending {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.file);
        let _ = std::fs::remove_file(self.file.with_extension("yes"));
    }
}

fn file(id: &str) -> Result<PathBuf> {
    ensure!(
        id.len() == 64 && id.bytes().all(|c| c.is_ascii_hexdigit()),
        "Geçersiz onay kodu"
    );
    Ok(crate::winaudit::protected_state_dir()?.join(format!("request-{id}.json")))
}

pub fn check(
    pending: &mut Option<Pending>,
    path: &str,
    body: &Value,
    id: Option<&str>,
) -> Result<Option<Value>> {
    if let Some(id) = id {
        let p = pending
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Onay süresi doldu"))?;
        ensure!(
            p.id == id
                && p.path == path
                && &p.body == body
                && p.start.elapsed() < Duration::from_secs(90),
            "İşlem değişti veya onay süresi doldu"
        );
        std::fs::remove_file(p.file.with_extension("yes"))?;
        *pending = None;
        return Ok(None);
    }
    let id = new_token()?;
    let file = file(&id)?;
    let summary = format!("{}\n{}", path.trim_start_matches("/api/"), body);
    ensure!(summary.len() <= 2048, "İstek çok uzun");
    std::fs::write(&file, summary)?;
    *pending = Some(Pending {
        id: id.clone(),
        path: path.into(),
        body: body.clone(),
        start: Instant::now(),
        file,
    });
    Ok(Some(json!({"approval":id})))
}

pub fn approve(id: &str) -> Result<()> {
    use windows_sys::Win32::UI::WindowsAndMessaging::*;
    ensure!(platform::is_elevated(), "Yönetici izni gerekli");
    let file = file(id)?;
    let summary = std::fs::read_to_string(&file)?;
    let question: Vec<u16> = format!("Bu işleme izin verilsin mi?\n\n{summary}\0")
        .encode_utf16()
        .collect();
    // SAFETY: both UTF-16 buffers are terminated and live through the modal call.
    let answer = unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            question.as_ptr(),
            windows_sys::core::w!("667 Shield"),
            MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING | MB_SETFOREGROUND,
        )
    };
    ensure!(answer == IDYES, "İptal edildi");
    std::fs::rename(&file, file.with_extension("yes"))?;
    Ok(())
}

#[test]
fn confirmation_is_required_bound_and_single_use() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("test.json");
    let body = json!({"on":false});
    let id = "a".repeat(64);
    let mut pending = Some(Pending {
        id: id.clone(),
        path: "/api/guard".into(),
        body: body.clone(),
        start: Instant::now(),
        file: file.clone(),
    });
    let mut submit = |path, body: &Value| check(&mut pending, path, body, Some(&id));
    assert!(submit("/api/guard", &body).is_err());
    std::fs::write(file.with_extension("yes"), "").unwrap();
    assert!(submit("/api/panic", &body).is_err());
    assert!(submit("/api/guard", &json!({"on":true})).is_err());
    assert!(submit("/api/guard", &body).unwrap().is_none());
    assert!(submit("/api/guard", &body).is_err());
}
