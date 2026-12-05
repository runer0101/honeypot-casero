//! Pruebas del registro: rotación mientras el programa sigue en marcha, eco sin
//! líneas falsificadas y lectura de un registro a medio escribir.

use honeypot::log::{parse_flat_object, Event, EventLog};
use std::fs;
use std::path::{Path, PathBuf};

/// La ruta del registro y la de su generación anterior (`.1`).
fn rutas(nombre: &str) -> (PathBuf, PathBuf) {
    let path = std::env::temp_dir().join(nombre);
    let respaldo = respaldo_de(&path);
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(&respaldo);
    (path, respaldo)
}

/// La ruta de respaldo: el original con `.1` detrás.
fn respaldo_de(path: &Path) -> PathBuf {
    let mut nombre = path.as_os_str().to_os_string();
    nombre.push(".1");
    PathBuf::from(nombre)
}

/// Las líneas no vacías de un archivo del registro.
fn lineas_no_vacias(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .expect("no se pudo leer el registro")
        .lines()
        .filter(|linea| !linea.trim().is_empty())
        .map(|linea| linea.to_string())
        .collect()
}

/// Un evento de prueba: ocupa unos cien bytes en el registro.
fn evento(numero: usize) -> Event {
    Event::new("ssh", "connect", "127.0.0.1:1", "s-1").with("n", &numero.to_string())
}

/// El registro rota mientras el programa sigue escribiendo, sin growing sin límite.
#[test]
fn el_registro_rota_mientras_el_programa_sigue_en_marcha() {
    let (path, respaldo) = rutas("honeypot-registro-rotacion-test.jsonl");

    // Un límite diminuto: el registro tiene que apartarse sin volver a abrirlo.
    let log = EventLog::open_con_maximo(&path, 1024).expect("no se pudo abrir el registro");
    for numero in 0..500 {
        log.append(&evento(numero)).expect("no se pudo escribir");
    }
    drop(log);

    // 1. La generación anterior existe: el registro se apartó mientras corría.
    assert!(
        respaldo.exists(),
        "el registro debe apartarse al llegar al límite, sin reabrirlo"
    );

    // 2. El archivo en uso no ha crecido sin límite.
    let tamano = fs::metadata(&path)
        .expect("no se pudo medir el registro")
        .len();
    assert!(
        tamano <= 1024 + 200,
        "el registro en uso debe seguir pegado al límite: {tamano} bytes"
    );

    // 3. Ninguna línea quedó partida: la evidencia sigue siendo legible.
    for archivo in [&path, &respaldo] {
        for linea in lineas_no_vacias(archivo) {
            assert!(
                parse_flat_object(&linea).is_some(),
                "línea rota en {archivo:?}: {linea}"
            );
        }
    }

    // 4. El último evento escrito sigue en el registro.
    let actuales = lineas_no_vacias(&path);
    let ultima = actuales.last().expect("el registro no puede estar vacío");
    assert!(
        ultima.contains("\"n\":\"499\""),
        "el último evento debe seguir en el registro: {ultima}"
    );
}

/// La rotación no se come ningún evento: los dos archivos juntos los guardan todos.
#[test]
fn al_rotar_no_se_pierde_el_ningun_evento() {
    let (path, respaldo) = rutas("honeypot-registro-sin-perdida-test.jsonl");
    let limite = 1024u64;

    let log = EventLog::open_con_maximo(&path, limite).expect("no se pudo abrir el registro");
    let mut eventos = 0usize;
    // Se escribe hasta que el registro rota: entonces se para y se mira.
    while !respaldo.exists() && eventos < 100 {
        log.append(&evento(eventos)).expect("no se pudo escribir");
        eventos += 1;
    }
    drop(log);

    assert!(
        respaldo.exists(),
        "el registro debe apartarse al llegar al límite"
    );

    // Todos los eventos escritos están en el registro, sin tocar ni uno.
    let total = lineas_no_vacias(&path).len() + lineas_no_vacias(&respaldo).len();
    assert_eq!(
        total, eventos,
        "la rotación no puede comerse ningún evento: {total} de {eventos}"
    );

    // Y ninguno de los dos archivos se va de la raya.
    for archivo in [&path, &respaldo] {
        let tamano = fs::metadata(archivo)
            .expect("no se pudo medir el registro")
            .len();
        assert!(
            tamano <= limite + 200,
            "{archivo:?} no debe pasar del límite: {tamano} bytes"
        );
    }
}
