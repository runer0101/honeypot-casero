# Modelo de amenazas — honeypot casero

## 1. Propósito y alcance

El honeypot es una **trampa de baja interacción** para un **laboratorio controlado y
autorizado**: emula un acceso SSH en texto (banner, `login:`, `Password:` y un shell falso) y
un login web falso, y registra credenciales, órdenes y clics en JSONL (`src/lib.rs:1-10`,
`src/trap.rs:12-15`, `src/trap.rs:189-191`). No es un servidor SSH real ni un servicio de
producción: no autentica, no bloquea y no explota al cliente.

**Límites de despliegue:**

- `serve` escucha por defecto en `127.0.0.1` (`src/main.rs:56`) y rechaza cualquier dirección
  que no sea loopback (`src/main.rs:97-99`, `src/trap.rs:62-64`).
- La guarda está dentro de las funciones que abren los sockets, no solo en la CLI
  (`src/trap.rs:117-122`, `src/trap.rs:323-328`); `attack` solo se conecta a loopback desde la
  CLI (`src/main.rs:181-186`).
- **No está diseñada para exponerse a internet** ni a una red corporativa: publicarla con un
  proxy inverso, reenvío de puertos o NAT rompe el supuesto del laboratorio
  (`docs/Q-A.md:170-173`).
- Autorización, aviso y conservación de datos son responsabilidad del operador
  (`docs/Q-A.md:141-173`).

## 2. Activos

| Activo | Por qué importa | Dónde se materializa |
| --- | --- | --- |
| Credenciales capturadas | usuario y contraseña enviados por el cliente | `src/trap.rs:245-262` (SSH), `src/trap.rs:505-528` (web) |
| Órdenes y descargas intentadas | revelan qué busca el atacante tras entrar | `src/trap.rs:293-303`; respuestas en `src/shell.rs:36-132` |
| Registro JSONL | evidencia principal; contiene datos personales y secretos | `src/log.rs:34-56`, `src/log.rs:135-165` |
| Host que ejecuta la trampa | sockets, hilos y permisos del proceso; mismo usuario que el operador | `src/trap.rs:123-154`, `src/trap.rs:329-360`, `src/main.rs:55-121` |
| Reputación y cumplimiento del operador | laboratorio autorizado, sin terceros ni datos reales | `docs/Q-A.md:141-173`, `src/attack.rs:10-25` |

## 3. Actores

- **Escáner de internet si se configura mal:** solo llega si alguien publica el puerto fuera
  de loopback; el código se niega a enlazar otra interfaz (`src/trap.rs:117-122`,
  `src/trap.rs:323-328`), pero no puede impedir un proxy o reenvío externo.
- **Cliente malicioso que sondea la trampa:** prueba líneas y cuerpos enormes, clientes lentos
  o muchas conexiones simultáneas; los límites de la tabla lo acotan.
- **Compañero curioso o usuario local:** puede leer o modificar el archivo de registro si los
  permisos del sistema lo permiten; el registro es texto plano y no tiene integridad propia
  (`src/log.rs:135-165`).
- **Analista:** consume el registro; los campos son entrada no confiable del atacante y deben
  tratarse como datos, no como instrucciones (`src/log.rs:59-76`, `src/log.rs:178-209`,
  `src/viewer.rs:220-328`).

## 4. Fronteras de confianza

- **Cliente ↔ sockets de la trampa:** TCP en loopback, bytes arbitrarios, sin TLS ni
  transporte SSH real (`src/lib.rs:5-10`, `src/trap.rs:12-15`); la entrada se parsea con topes
  de línea, cabecera y cuerpo (`src/trap.rs:47-55`, `src/trap.rs:425-482`).
- **Trampa ↔ archivo de registro:** un objeto JSON por línea, serializado y escrito bajo mutex
  (`src/log.rs:78-86`, `src/log.rs:135-165`); sin firma, cifrado ni cadena de integridad.
- **Trampa ↔ host:** el shell falso devuelve cadenas y no ejecuta procesos ni abre conexiones
  salientes (`src/shell.rs:36-79`, `src/shell.rs:82-132`); el proceso conserva los privilegios
  del usuario que lo lanza (`src/main.rs:55-121`).
- **Red del laboratorio:** solo loopback; no hay control de tasa por IP ni pool de hilos
  (`docs/Q-A.md:234-236`), y la exposición externa queda fuera de diseño.

## 5. Amenazas y mitigaciones

| Amenaza | Mitigación en el código | Dónde |
| --- | --- | --- |
| Agotamiento de memoria con una línea sin salto de línea | tope de 8 KiB por línea; al superarlo se cierra la sesión y se anota `linea_demasiada_larga` | `src/trap.rs:52-55`, `src/trap.rs:204-229`, `src/trap.rs:825-847`; `tests/integration.rs:387` |
| Memoria agotada por cabecera o cuerpo HTTP enormes | cabecera máxima 8 KiB; cuerpo máximo 4 KiB con `413` y evento `http_cuerpo_demasiado_grande`; `chunked` también se corta a 4 KiB | `src/trap.rs:46-50`, `src/trap.rs:425-473`, `src/trap.rs:640-720`, `src/trap.rs:867-883`; `tests/integration.rs:521`, `tests/integration.rs:613` |
| Agotamiento de conexiones o multiplicación de hilos | máximo 32 conexiones simultáneas por trampa con cupo RAII (`CupoActivo::drop`); al llenarse, la conexión sobrante se cierra en el bucle de aceptación y se anota `limite_conexiones`, sin crear otro hilo | `src/trap.rs:26-32`, `src/trap.rs:66-111`, `src/trap.rs:134-144`, `src/trap.rs:340-350`; `tests/integration.rs:773`, `tests/integration.rs:847` |
| Cliente lento o que gotea bytes para no cerrar nunca | plazo absoluto de sesión de 5 minutos comprobado en cada byte; `read_timeout` y `write_timeout`; cuerpo HTTP con plazo de 10 s | `src/trap.rs:38`, `src/trap.rs:44`, `src/trap.rs:180-200`, `src/trap.rs:383-388`, `src/trap.rs:825-857`; `tests/integration.rs:306`, `tests/integration.rs:427` |
| Fuerza bruta de credenciales sin fin | máximo 10 pares procesados por sesión; el que excede el tope dispara `limite_intentos` y cierra; se acepta la tercera para poder observar el shell | `src/trap.rs:18-24`, `src/trap.rs:232-265`; `tests/integration.rs:57`, `tests/integration.rs:252` |
| Crecimiento sin límite del registro | rotación a 8 MiB mientras el proceso corre, conservando una generación `.1`; escritura bajo mutex, `flush` por evento y `sync_all` cada 100 eventos | `src/log.rs:88-99`, `src/log.rs:135-165`, `src/log.rs:213-231`; `tests/registro.rs:41`, `tests/registro.rs:87` |
| Exposición accidental fuera de loopback | guarda en la CLI y en las funciones de apertura de socket; no hay bandera para saltarla; `attack` también valida loopback en la CLI | `src/main.rs:56`, `src/main.rs:97-99`, `src/main.rs:181-186`, `src/trap.rs:62-64`, `src/trap.rs:117-122`, `src/trap.rs:323-328`; `src/trap.rs:891`, `src/trap.rs:899` |
| Ejecución de órdenes o contacto con terceros | shell falso solo devuelve texto; descarga simulada de 1024 bytes; URL de demo en RFC 5737 `198.51.100.7`; credenciales sintéticas | `src/shell.rs:36-79`, `src/shell.rs:82-132`, `src/attack.rs:10-25`; `tests/integration.rs:57`, `src/shell.rs:169` |
| Inyección de líneas falsas en la terminal del operador | el eco en pantalla escapa saltos de línea y caracteres de control | `src/log.rs:178-209`; `src/log.rs:526` |
| Mal uso legal o de datos personales | solo laboratorio autorizado; credenciales inventadas; aviso, base legal, conservación corta y responsable en la guía legal | `docs/Q-A.md:141-173`; `src/main.rs:28-29` |

## 6. Riesgos residuales y no-objetivos

- **Baja interacción:** no hay *key exchange*, criptografía SSH, TLS ni TTY; un cliente `ssh`
  real falla en el handshake y el shell falso solo responde cadenas fijas (`src/lib.rs:5-10`,
  `src/shell.rs:36-79`, `docs/Q-A.md:78-93`).
- **Sin atribución:** el `peer` es solo la dirección del socket (`src/trap.rs:800-805`); no hay
  DNS inverso, geolocalización ni identificación del atacante.
- **El registro es evidencia no confiable y sin integridad:** es JSONL en claro, sin firma ni
  cadena de hashes (`src/log.rs:135-165`); cualquiera con acceso al archivo puede leerlo o
  alterarlo. Restrinja permisos, aplique conservación corta y, si importa la cadena de
  custodia, calcule hashes o envíelo fuera del equipo. La rotación conserva solo `.1` y
  sustituye la generación anterior (`src/log.rs:223-230`).
- **Datos hostiles en el registro:** el visor tolera bytes inválidos y líneas rotas
  (`src/viewer.rs:42-59`), pero imprime campos del atacante como texto
  (`src/viewer.rs:220-328`); no ejecute ni interprete el contenido como instrucciones.
- **Hilos acotados, no gratuitos:** hay un hilo aceptador por trampa y un hilo por conexión
  activa (`src/trap.rs:128-154`, `src/trap.rs:334-360`); el tope es 32 por trampa (hasta 64
  sesiones si SSH y web corren juntas), sin pool ni tasa por IP (`docs/Q-A.md:234-236`).
- **Privilegios del proceso:** `serve` no baja privilegios ni aplica sandbox
  (`src/main.rs:55-121`); ejecútelo con un usuario dedicado sin privilegios, nunca como root,
  y nunca lo publique en una interfaz no loopback (`docs/Q-A.md:170-173`).
- **No es un honeypot de producción:** no hay alta interacción, contención de exploits,
  autenticación real ni promesa de atrapar a un atacante sofisticado; para eso el propio
  documento recomienda otro proyecto (`docs/Q-A.md:94-100`).
