//! Python conversion for HTTP/1.x messages parsed the way dpkt does.
use octetrail::http::{self, BodyMode};
use pyo3::exceptions::{PyException, PyValueError};
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::{PyBytes, PyList};
pyo3::create_exception!(_native, HttpFormatError, PyException);
pyo3::create_exception!(_native, HttpOverflowError, PyException);

fn error(e: http::Error) -> PyErr {
    match e {
        http::Error::NeedData(_) => crate::TruncatedError::new_err(e.to_string()),
        http::Error::Overflow => HttpOverflowError::new_err(e.to_string()),
        _ => HttpFormatError::new_err(e.to_string()),
    }
}

static ORDERED_DICT: PyOnceLock<Py<PyAny>> = PyOnceLock::new();

/// The headers that start at `start` as dpkt's ordered dict (one value, or a
/// list of values when a name repeats), and the offset after them.
#[pyfunction]
#[pyo3(signature = (raw, start=0))]
fn _http_parse_headers<'py>(
    py: Python<'py>,
    raw: &[u8],
    start: usize,
) -> PyResult<(Bound<'py, PyAny>, usize)> {
    let data = raw
        .get(start..)
        .ok_or_else(|| PyValueError::new_err("start is past the end"))?;
    let (rows, used) = http::parse_headers(data).map_err(error)?;
    let dict = ORDERED_DICT
        .get_or_try_init(py, || {
            Ok::<_, PyErr>(py.import("collections")?.getattr("OrderedDict")?.unbind())
        })?
        .bind(py)
        .call0()?;
    for (name, mut values) in rows {
        if values.len() == 1 {
            dict.set_item(name, values.pop())?;
        } else {
            dict.set_item(name, PyList::new(py, values)?)?;
        }
    }
    Ok((dict, start + used))
}

/// A chunked body and the number of bytes it used.
#[pyfunction]
fn _http_parse_chunked<'py>(py: Python<'py>, raw: &[u8]) -> PyResult<(Bound<'py, PyBytes>, usize)> {
    let (body, used) = http::parse_body(raw, BodyMode::Chunked).map_err(error)?;
    Ok((PyBytes::new(py, &body), used))
}

pub fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("HttpFormatError", module.py().get_type::<HttpFormatError>())?;
    module.add(
        "HttpOverflowError",
        module.py().get_type::<HttpOverflowError>(),
    )?;
    module.add_function(wrap_pyfunction!(_http_parse_headers, module)?)?;
    module.add_function(wrap_pyfunction!(_http_parse_chunked, module)?)?;
    Ok(())
}
