# Decisiones de código — honeypot casero

Cada entrada resume una decisión defendible en una revisión: qué se decidió, por qué, qué
alternativa se descartó, dónde está en el código y qué prueba la fija. Las rutas son relativas
a la raíz del repositorio.

## 1. Solo biblioteca estándar (cero dependencias externas)

- **Decisión:** el crate no declara dependencias; `Cargo.lock` contiene solo `honeypot`.
- **Por qué:** laboratorio sin red, binario pequeño y auditable, sin cadena de suministro que
  actualizar (`Cargo.toml:1-15`, `Cargo.lock:5-7`).
- **Alternativa rechazada:** `tokio` + `serde` para async/JSON; añade crates, versiones y
  superficie de ataque para un servicio de laboratorio.
- **Dónde:** `Cargo.toml:1-15`, `Cargo.lock:5-7`, parser JSON propio en `src/log.rs:278-332`.
- **Prueba:** la suite de integración usa sockets y JSON de `std` sin crates externos
  (`tests/integration.rs:57`, `tests/integration.rs:141`).

## 2. Escucha solo en loopback, con la guarda dentro de la biblioteca

- **Decisión:** `serve` usa `127.0.0.1` por defecto; `is_loopback` rechaza cualquier otra IP;
  `start_ssh_trap` y `start_http_trap` repiten la comprobación; `attack` también valida
  loopback en la CLI.
- **Por qué:** el laboratorio no debe poder publicarse por accidente ni desde la CLI ni usando
  la biblioteca como dependencia.
- **Alternativa rechazada:** permitir `--bind 0.0.0.0` con un aviso; un flag así convierte una
  configuración de demo en una exposición real.
- **Dónde:** `src/main.rs:56`, `src/main.rs:97-99`, `src/main.rs:181-186`,
  `src/trap.rs:62-64`, `src/trap.rs:117-122`, `src/trap.rs:323-328`.
- **Prueba:** unitarias `src/trap.rs:891` y `src/trap.rs:899`; la integración solo abre en
  `127.0.0.1:0` (`tests/integration.rs:60`).

## 3. Registro JSONL append-only con mutex, `flush` por evento y `sync` periódico

- **Decisión:** un objeto JSON por línea; `EventLog` protege el `File` con `Mutex`; cada
  `append` hace `flush` y cada 100 eventos `sync_all`.
- **Por qué:** el registro se lee con `cat` o con el visor sin base de datos; las sesiones
  concurrentes no deben entrelazar líneas; el volcado por evento permite seguirlo en vivo y
  el `sync` acota la pérdida ante un corte de luz.
- **Alternativa rechazada:** base de datos (dependencia y esquema) o buffer sin `flush`
  (evidencia incompleta si el proceso muere).
- **Dónde:** `src/log.rs:34-56`, `src/log.rs:78-99`, `src/log.rs:135-165`.
- **Prueba:** `tests/registro.rs:41` (todas las líneas siguen siendo JSON tras rotar),
  `tests/integration.rs:57` (eventos de una sesión completa); unitaria `src/log.rs:444`.

## 4. Rotación del registro a 8 MiB mientras corre, con una sola generación `.1`

- **Decisión:** `MAX_LOG_BYTES = 8 MiB`; antes de cada escritura, bajo mutex, si el archivo
  llegó al límite se renombra a `<archivo>.1` (sustituyendo al anterior) y se abre uno nuevo.
- **Por qué:** un laboratorio que corre semanas no puede llenar el disco; rotar solo al abrir
  dejaría crecer el archivo mientras el servidor está vivo; una sola generación acota el uso
  a aproximadamente el doble del límite.
- **Alternativa rechazada:** rotar solo en `open` (el servidor nunca reabre) o conservar
  generaciones ilimitadas sin política de retención.
- **Dónde:** `src/log.rs:88-99`, `src/log.rs:135-150`, `src/log.rs:213-231`.
- **Prueba:** `tests/registro.rs:41` (rota con un límite de 1024 B y no deja crecer el archivo),
  `tests/registro.rs:87` (la rotación no pierde ningún evento); unitarias `src/log.rs:462`,
  `src/log.rs:497`, `src/log.rs:548`.

## 5. Línea máxima de 8 KiB: memoria acotada frente a clientes sin salto de línea

- **Decisión:** `MAX_LINE_BYTES = 8_192`; `read_line` devuelve `DemasiadoLarga` al superarlo y
  la sesión se cierra anotando `linea_demasiada_larga`.
- **Por qué:** sin tope, un cliente podía hacer crecer el `Vec<u8>` de una línea sin límite;
  el tope cubre usuario, contraseña y órdenes del shell.
- **Alternativa rechazada:** truncar la línea y seguir; perdería evidencia y dejaría al
  cliente creyendo que la orden se ejecutó.
- **Dónde:** `src/trap.rs:52-55`, `src/trap.rs:204-229`, `src/trap.rs:280-290`,
  `src/trap.rs:819-857`.
- **Prueba:** `tests/integration.rs:387` (10 000 bytes sin salto cierran la sesión y dejan
  `linea_demasiada_larga`).

## 6. Plazo absoluto de sesión y timeouts de lectura/escritura (5 min y 10 s para cuerpo)

- **Decisión:** `TIEMPO_MAXIMO_SESION = 300 s` y `TIEMPO_MAXIMO_CUERPO = 10 s`; se fijan
  `read_timeout` y `write_timeout` en el socket; `read_line` comprueba el plazo absoluto en
  cada byte; el cuerpo HTTP usa el plazo corto.
- **Por qué:** un atacante que gotea un byte cada 100 ms no puede mantener la sesión, y un
  cliente que no lee no deja el hilo bloqueado escribiendo.
- **Alternativa rechazada:** confiar solo en el timeout de inactividad (el goteo lo evita) o
  no poner timeout de escritura.
- **Dónde:** `src/trap.rs:34-44`, `src/trap.rs:180-200`, `src/trap.rs:383-388`,
  `src/trap.rs:819-857`.
- **Prueba:** `tests/integration.rs:306` (silencio → `sesion_timeout`),
  `tests/integration.rs:427` (goteo → se cumple el plazo absoluto).

## 7. Tope de 32 conexiones simultáneas por trampa con cupo RAII

- **Decisión:** `MAX_CONEXIONES_SIMULTANEAS = 32`; `Cupo::reservar` usa un `AtomicUsize` con
  CAS; `CupoActivo::drop` devuelve el cupo; si no hay cupo, la conexión se cierra en el bucle
  de aceptación y se anota `limite_conexiones` con el máximo aplicado.
- **Por qué:** un cliente no puede abrir conexiones en masa para multiplicar hilos o agotar
  la máquina; RAII garantiza que el cupo se libere aunque la sesión termine por error.
- **Alternativa rechazada:** no limitar conexiones, o llevar la cuenta manualmente (se pierde
  el cupo si una sesión retorna antes de decrementar).
- **Dónde:** `src/trap.rs:26-32`, `src/trap.rs:66-111`, `src/trap.rs:134-144`,
  `src/trap.rs:340-350`.
- **Prueba:** `tests/integration.rs:773` (SSH) y `tests/integration.rs:847` (web): llenan 32,
  la sobrante no recibe respuesta, se anota `limite_conexiones` y al cerrar una sesión se
  libera el cupo.

## 8. Modelo de hilos: un aceptador por trampa y un hilo por conexión activa (máximo 32)

- **Decisión:** cada trampa lanza un hilo aceptador; por cada conexión que obtiene cupo se
  lanza un hilo con `thread::Builder::new().spawn`; al agotar el cupo no se lanza hilo. No hay
  pool ni runtime async.
- **Por qué:** con la biblioteca estándar y sockets bloqueantes es lo más simple; el cupo de
  32 acota el coste máximo y evita el crecimiento sin control de hilos.
- **Alternativa rechazada:** `tokio`/async (dependencia y reescritura) o un hilo por conexión
  sin tope (el problema de agotamiento que corrigió la v0.3.0).
- **Dónde:** `src/trap.rs:123-154`, `src/trap.rs:329-360`.
- **Prueba:** `tests/integration.rs:773` y `tests/integration.rs:847` fijan el tope, el cierre
  de la sobrante y la liberación del cupo (no hay prueba que cuente hilos del sistema).

## 9. Hasta 10 credenciales por sesión y aceptar la tercera para observar el shell

- **Decisión:** `MAX_INTENTOS = 10`; se rechazan los dos primeros pares
  (`MAX_FAILED_ATTEMPTS = 2`) y se acepta el tercero; el par que excede el tope dispara
  `limite_intentos`, responde `Too many authentication failures.` y cierra.
- **Por qué:** un honeypot es una cámara: si nunca deja entrar no se ven órdenes ni descargas;
  el tope distingue a un atacante curioso de un script de fuerza bruta y acota el coste.
- **Alternativa rechazada:** rechazar siempre (no se observa el shell) o aceptar todo sin tope
  (fuerza bruta sin límite y sesión eterna).
- **Dónde:** `src/trap.rs:18-24`, `src/trap.rs:232-265`, `src/trap.rs:293-303`.
- **Prueba:** `tests/integration.rs:57` (dos rechazos y tercero aceptado, con órdenes y
  descarga), `tests/integration.rs:252` (tope de 1 y 2 intentos, cierre y `limite_intentos`).

## 10. Cabecera 8 KiB, cuerpo 4 KiB, `chunked` acotado y evidencia exacta en hexadecimal

- **Decisión:** `MAX_HEAD_BYTES = 8192` y `MAX_BODY_BYTES = 4096`; un `Content-Length` mayor o
  un `chunked` acumulado mayor se rechazan con `413` y evento
  `http_cuerpo_demasiado_grande` sin leer/truncar; `chunked` mal formado se anota como
  `http_cuerpo_invalido` y cierra; un cuerpo no UTF-8 se guarda como texto lossy más
  `cuerpo_hex` exacto.
- **Por qué:** evita memoria ilimitada y no pierde credenciales ni bytes de evidencia; truncar
  en silencio sería peor que rechazar.
- **Alternativa rechazada:** leer todo y truncar, o confiar en `Content-Length`/`chunked` sin
  tope.
- **Dónde:** `src/trap.rs:46-50`, `src/trap.rs:425-482`, `src/trap.rs:485-528`,
  `src/trap.rs:640-720`, `src/trap.rs:724-742`, `src/trap.rs:867-883`.
- **Prueba:** `tests/integration.rs:521` (413), `tests/integration.rs:563` (`chunked` válido),
  `tests/integration.rs:613` (`chunked` > 4 KiB → 413), `tests/integration.rs:648` (`chunked`
  mal formado), `tests/integration.rs:705` (no UTF-8 conserva el hex exacto).

## 11. La trampa web registra credenciales y clics, pero nunca autentica

- **Decisión:** `GET /` sirve un formulario falso; `POST /login` parsea `user` y `password`
  con `parse_form`/`url_decode`, registra `http_post` y responde `200` con un panel falso; las
  páginas `/panel`, `/cuenta`, `/transferencia` y `/descargar-factura` registran `http_click`;
  cualquier otra ruta devuelve `404` anotado; la query string se separa para enrutar pero se
  conserva en el registro.
- **Por qué:** es una trampa de observación: si autenticara de verdad o negara el acceso, el
  atacante se iría; cada clic posterior revela qué busca.
- **Alternativa rechazada:** implementar autenticación real (fuera de alcance y crearía un
  servicio vulnerable real) o devolver `404` a todo (no se observa el siguiente paso).
- **Dónde:** `src/trap.rs:397-420`, `src/trap.rs:495-554`, `src/trap.rs:749-798`.
- **Prueba:** `tests/integration.rs:141` (credenciales), `tests/integration.rs:341` (clics),
  `tests/integration.rs:479` (query string), `tests/integration.rs:225` (404 anotado).

## 12. El shell falso y las descargas son cadenas: nunca ejecuta ni sale a la red

- **Decisión:** `shell::respond` devuelve texto fijo y, para `wget`/`curl`, una `Descarga`
  simulada de 1024 bytes; no invoca procesos ni resuelve o abre la URL. La demo usa
  `198.51.100.7` (RFC 5737) y contraseñas sintéticas.
- **Por qué:** es un laboratorio: no debe ejecutar órdenes del atacante ni contactar terceros;
  la descarga se registra como evidencia sin tráfico real.
- **Alternativa rechazada:** ejecutar en un contenedor/SSH real (alta interacción y mucha más
  superficie) o usar una URL real (podría generar tráfico a terceros).
- **Dónde:** `src/shell.rs:36-79`, `src/shell.rs:82-132`, `src/attack.rs:10-25`,
  `src/trap.rs:293-303`.
- **Prueba:** `tests/integration.rs:57` (registra `download_attempt` de `wget`),
  `tests/integration.rs:182` (cada orden del atacante simulado tiene respuesta); unitarias
  `src/shell.rs:169`, `src/shell.rs:180`, `src/attack.rs:203`, `src/attack.rs:209`.

Nota de trazabilidad: los flags de la CLI (`src/main.rs:13-27`, `src/main.rs:55-214`) no
tienen prueba propia en `tests/`; se omiten como decisión separada porque son un parseo
delgado sobre la biblioteca y las guardas de loopback ya están cubiertas arriba.
