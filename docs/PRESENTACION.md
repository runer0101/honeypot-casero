# Presentación — 12 minutos

La exposición completa está repartida en cuatro documentos, duplicados en los dos
repositorios para que todo esté a mano en el stand:

| Documento | Para qué sirve |
| --- | --- |
| [`GUION.md`](GUION.md) | El guion minuto a minuto: qué se dice, cuándo y con qué diapositiva |
| [`DEMO.md`](DEMO.md) | Paso a paso de las demos en vivo (la del inspector es opcional) y el plan B si el aula falla |
| [`Q-A.md`](Q-A.md) | Banco de preguntas del jurado: respuesta corta y respuesta completa |
| [`DIAPOSITIVAS.md`](DIAPOSITIVAS.md) | El contenido de las diapositivas |

Los dos proyectos:

- [`analizador-phishing`](https://github.com/runer0101/analizador-phishing) — detecta enlaces de phishing **sin
  visitarlos**.
- [`honeypot-casero`](https://github.com/runer0101/honeypot-casero) — registra lo que hace el atacante cuando entra.
- `phishing-inspector` — la tercera pieza, en este mismo repositorio: cuando el primero da
  positivo, abre el enlace dentro de una jaula (`scripts/aislar.sh`) y dice a dónde lleva de
  verdad; con `scripts/sandbox.sh` además lo renderiza en un navegador **sin red** y deja una
  captura. No tiene demo web: necesita red y aislamiento.

**Narrativa central:** «Defendemos el phishing desde dos frentes: **antes del clic** y
**después del clic**».

**Regla de oro:** el público tiene que ver funcionando las dos herramientas; todo lo demás
es contexto. Si el tiempo aprieta, se recorta la explicación y **nunca** las demos.

Preparación del día: [`CHECKLIST-EXPOSICION.md`](CHECKLIST-EXPOSICION.md) ·
ensayo en casa: [`ENSAYO.md`](ENSAYO.md).
