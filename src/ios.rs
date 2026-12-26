use std::{
    ffi::{CStr, c_char},
    net::TcpListener,
    path::PathBuf,
};
use tokio::runtime::Runtime;

fn start(directory: PathBuf) -> std::io::Result<Runtime> {
    let app = crate::router(directory)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let listener = TcpListener::bind("127.0.0.1:6969")?;
    listener.set_nonblocking(true)?;
    let listener = {
        let _guard = runtime.enter();
        tokio::net::TcpListener::from_std(listener)?
    };
    runtime.spawn(async move {
        if let Err(error) = axum::serve(listener, app).await {
            eprintln!("Anisette listener failed: {error}");
        }
    });
    Ok(runtime)
}

/// # Safety
/// The caller provides a valid null-terminated UTF-8 path for this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn anisette_start(directory: *const c_char) -> *mut Runtime {
    if directory.is_null() {
        return std::ptr::null_mut();
    }
    let Ok(path) = unsafe { CStr::from_ptr(directory) }.to_str() else {
        return std::ptr::null_mut();
    };
    match start(PathBuf::from(path)) {
        Ok(runtime) => Box::into_raw(Box::new(runtime)),
        Err(error) => {
            eprintln!("Anisette startup failed: {error}");
            std::ptr::null_mut()
        }
    }
}

/// # Safety
/// Pass a live handle from anisette_start exactly once, outside the Rust runtime.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn anisette_stop(server: *mut Runtime) {
    if !server.is_null() {
        drop(unsafe { Box::from_raw(server) });
    }
}
