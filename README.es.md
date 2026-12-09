# infoblox-audit

[English](README.md) | **Español**

[![CI](https://github.com/jpesqueda/infoblox_audit/actions/workflows/ci.yml/badge.svg)](https://github.com/jpesqueda/infoblox_audit/actions/workflows/ci.yml)

Herramienta de consola para **auditar Infoblox NIOS vía WAPI, en solo lectura**. Sirve para:

- ver la estructura del Grid;
- buscar en IPAM, DHCP y DNS, con una entrada o con un hostfile completo;
- obtener hallazgos de auditoría y un reporte en HTML, JSON o CSV.

Solo hace peticiones `GET`. La herramienta (ayuda, mensajes y columnas) está en inglés.

La guía con un ejemplo de cada opción está en [GUIA.md](GUIA.md) (español) y en
[GUIDE.md](GUIDE.md) (inglés).

## Instalación

```bash
pip install infoblox-audit        # o: pipx install infoblox-audit
infoblox-audit --version
```

Desde el código, sin instalar:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python infoblox_audit.py --version
```

## Inicio rápido

En modo interactivo, la herramienta pide el usuario, la contraseña (oculta) y el modo.
Después de cada resultado vuelve a pedir un modo, hasta que escribas `quit`.

```
$ infoblox-audit --url gm.example.com
infoblox-audit 1.0.2 · interactive mode (type 'quit' or press Ctrl+C to exit)
Username: auditor_ro
Password:
Connected to https://gm.example.com · WAPI v2.12.3

Mode [search, structure, ipam, dhcp, dns, audit, report, info, quit] [search]: search
Query: FQDN, IP, MAC or text (several separated by spaces), or @file for a hostfile: @hosts.txt
Type filter (all, dns, ipam, dhcp) [all]: dns,dhcp
Also use WAPI Global Search? (y/N) [n]:
```

En modo directo:

```bash
infoblox-audit search -hf hosts.txt --type dns,dhcp --url gm.example.com -u auditor_ro
```

```
Results for 3 entries (10)
+--------+--------------------+--------------------------+--------------------+--------------------+--------------------+---------------------------------+---------+
| Type   | Query              | Name                     | Object             | Matched property   | Matched Value      | IP Address / Date               | View    |
|--------+--------------------+--------------------------+--------------------+--------------------+--------------------+---------------------------------+---------|
| DNS    | peskicorp.peski.mx | peskicorp.peski.mx       | A Record           | Name               | peskicorp.peski.mx | 10.20.30.40                     | default |
| DNS    | peskicorp.peski.mx | 40.30.20.10.in-addr.arpa | PTR Record         | Domain Name        | peskicorp.peski.mx | 10.20.30.40                     | default |
| DHCP   | peskicorp.peski.mx | peskicorp                | DHCP Lease         | Client Hostname    | peskicorp          | 10.20.30.120 (2025-12-06 05:46) | default |
| DNS    | aa:bb:cc:dd:ee:01  | srv.peski.mx             | Host Record        | MAC Address        | aa:bb:cc:dd:ee:01  | 10.50.0.5                       | default |
| DHCP   | aa:bb:cc:dd:ee:01  | impresora                | Fixed Address      | MAC Address        | aa:bb:cc:dd:ee:01  | 10.20.30.5                      | default |
...
```

## Configuración

El orden de prioridad es: opciones de la línea de comandos, luego variables de entorno y
al final `~/.infoblox.ini`.

| Opción | Variable de entorno | Clave INI | Notas |
|---|---|---|---|
| `--url` | `INFOBLOX_URL` | `url` | Grid Master; agrega `https://` si falta |
| `-u, --user` | `INFOBLOX_USER` | `user` | Si falta, lo pide (cuando hay terminal interactiva) |
| `-p, --password` | `INFOBLOX_PASSWORD` | `password` | Si falta, la pide oculta. `-p` solo obliga a pedirla. Evita `-p clave`: queda en el historial del shell |
| `--wapi-version` | `INFOBLOX_WAPI_VERSION` | `wapi_version` | `auto` (por defecto) elige la versión más alta que soporta el Grid |
| `-k, --insecure` | `INFOBLOX_VERIFY_SSL=false` | `verify_ssl` | Solo para laboratorio |
| | `INFOBLOX_CA_BUNDLE` | `ca_bundle` | Certificado de la CA del Grid |
| `--timeout` | `INFOBLOX_TIMEOUT` | `timeout` | En segundos; por defecto 60 |

Copia `infoblox.ini.example` a `~/.infoblox.ini` y protégelo con `chmod 600`. Usa un
usuario de API de **solo lectura**. Si al usuario le falta permiso sobre algún objeto, esa
consulta se reporta como error y el resto sigue.

## Comandos

| Comando | Qué muestra |
|---|---|
| `info` | Versión WAPI, nombre del Grid y miembros: IP, rol, plataforma, hardware, HA, versión NIOS, DNS/DHCP encendidos, estado del nodo y servicios con falla |
| `structure` | Árbol: miembros, network views, contenedores, redes y rangos (con utilización y servidor DHCP), vistas DNS y zonas por tipo |
| `ipam` | Contenedores y redes IPv4/IPv6 con utilización, miembros DHCP, comentario y atributos extensibles; network views |
| `dhcp` | Miembros DHCP, rangos (servidor o failover, utilización), failover, shared networks, redes con DHCP y fixed addresses por red; opciones `--fixed` y `--leases` |
| `dns` | Vistas y zonas authoritative/forward/delegated/stub con primarios, secundarios o NS group; NS groups; `--zone X` lista registros; `--count-records` |
| `search` | Uno o varios FQDN, IP, MAC, OUI o texto, o `-hf ARCHIVO`; `--type dns,ipam,dhcp`; `--global` agrega el Global Search de WAPI |
| `audit` | Hallazgos con severidad CRIT/WARN/INFO; `--type grid,dns,ipam,dhcp` |
| `report` | Todo en una carpeta: `report.html`, `infoblox_audit.json`, `structure.txt` y un CSV por tabla |

Estas opciones sirven en todos los comandos y pueden ir antes o después del comando:

- `--view` y `--network-view`
- `--format table|json|csv` y `-o/--output`
- `--limit` y `--width`
- `--table-style`: cualquier estilo de tabulate (`psql` por defecto, `grid`, `github`, `simple`, `fancy_grid`…)
- `-v/--verbose`

```bash
infoblox-audit info
infoblox-audit structure --network-view default --depth 2 --no-ranges
infoblox-audit ipam --min-util 80 --filter 'Site=CDMX'
infoblox-audit dhcp --leases
infoblox-audit dns --zone example.com --view default
infoblox-audit search host.example.com 10.20.30.40 0050.56aa.bbcc
infoblox-audit search -hf /etc/hosts --type dns
infoblox-audit audit --type dhcp,ipam --min-severity WARN
infoblox-audit report --out ./infoblox_report
infoblox-audit search -hf hosts.txt --format csv -o results/
```

## Búsqueda

El tipo de cada entrada se detecta solo:

| Entrada | Qué consulta |
|---|---|
| FQDN | Registros A, AAAA, Host, CNAME (como alias y como destino), PTR, MX, TXT y SRV, la zona y los leases por hostname; luego sigue cada IP encontrada |
| IP (v4/v6) | Estado IPAM, A/AAAA, Host, PTR, fixed address, lease y la red que la contiene |
| MAC (`aa:bb:cc:dd:ee:ff`, `AA-BB-…`, `aabb.ccdd.eeff`, `aabbccddeeff`) | Fixed addresses, leases, IPAM, Host records y filtros MAC; luego sigue cada IP encontrada (`--no-follow` lo evita) |
| MAC parcial / OUI (`00:50:56`) | Fixed addresses, leases y filtros MAC que empiezan así |
| Texto | Global Search de WAPI |

**Hostfile** (`-hf/--hostfile`):

- Una entrada por línea; `#` inicia un comentario y las líneas vacías se ignoran.
- Si una línea tiene varias palabras, cada una cuenta como entrada, así que `/etc/hosts` funciona tal cual.
- Se ignoran `localhost` y las direcciones loopback o multicast.
- `-hf -` lee de stdin.

**Columnas:**

| Columna | Qué es |
|---|---|
| `Type` | Apartado donde se encontró la línea: DNS, IPAM o DHCP |
| `Query` | Entrada que encontró la línea (solo aparece con varias entradas) |
| `Name` | Nombre del objeto |
| `Object` | Tipo de objeto |
| `Matched property` / `Matched Value` | Campo que coincidió con la búsqueda y su valor |
| `IP Address / Date` | IP del objeto y, si tiene, una fecha (p. ej. el fin del lease) |
| `Comment`, `View` | Comentario del objeto y vista DNS o network view |

`--layout classic` cambia esas columnas por Type / Object type / Name / Value / View.

**`--type`** deja solo los apartados indicados y además se salta las consultas de los
otros, así que la búsqueda es más rápida.

**Respaldo con Global Search**: si las consultas específicas de una entrada no encuentran
nada (por ejemplo, un tipo de registro que no cubren o un nombre parcial), la herramienta
pregunta al Global Search de WAPI. Ese busca coincidencias parciales en todos los tipos de
objeto, como la barra de búsqueda del Grid Manager. `--no-fallback` lo desactiva; `--global`
lo agrega siempre.

**Progreso y tiempo**: mientras corre, muestra una barra de progreso verde de `rich`
(`Progress : ━━━━━━━━━━╺━━━━━━━━  50%`) por stderr (solo en una
terminal, así que JSON/CSV y pipes quedan limpios; `--no-progress` la oculta). Al final
muestra `Completed in 4.37 s (41 WAPI queries)`; el JSON trae `meta.elapsed_seconds`.

## Chequeos de auditoría

- **GRID**: nodo `FAILED/OFFLINE` (CRIT) o `WARNING`; servicios (DNS, DHCP, NTP…) en `FAILED/WARNING`.
- **IPAM**: redes ≥ `--crit` (CRIT) o ≥ `--warn` (WARN); contenedores casi llenos; redes al 0 % (posibles huérfanas); redes deshabilitadas; redes sin comentario ni atributos extensibles; con `--deep`, conflictos de IP en las primeras `--deep-max` redes.
- **DHCP**: rangos ≥ umbrales; rangos sin servidor; rangos que apuntan a un failover inexistente; rangos deshabilitados; redes con miembro DHCP pero sin rangos; MAC repetida en varias fixed addresses.
- **DNS**: zonas autoritativas sin primario ni NS group; zonas con un solo servidor; zonas deshabilitadas o bloqueadas; forward zones sin forwarders; vistas DNS sin zonas.

## Compatibilidad entre versiones WAPI

- Con `auto` lee `/wapi/vX/?_schema` y usa la versión más alta soportada. Si pides una versión
  que el Grid no tiene, usa la más cercana inferior y te avisa.
- Antes de pedir campos extra lee el `_schema` de cada objeto y **omite los campos que tu
  versión no tiene**. Quedan listados en el JSON bajo `meta.unsupported_fields`.
- Si tu versión no tiene un objeto (p. ej. `zone_stub`), lo salta.
- Pagina los resultados grandes con `_paging`. Si un objeto no admite paginación, reintenta sin ella.
- Una consulta fallida nunca detiene la herramienta: se cuenta y se muestra con `-v`.

## Notas

- WAPI entrega `utilization` y `dhcp_utilization` en décimas de porcentaje (425 = 42.5 %);
  la herramienta los muestra en %.
- El rol de Grid Master se deduce del `upgrade_group` del miembro, y la versión NIOS de
  `upgradestatus`. Si tu usuario no puede leer ese objeto, la columna sale vacía.
- `tabulate` es una dependencia. Si no está instalado, la herramienta usa su propio
  dibujador de tablas.
- `rich` dibuja la barra de progreso. Si no está instalado, se usa una barra de texto simple.
- Probado contra un WAPI simulado, no contra un Grid real. Si algún campo o filtro se
  comporta distinto en tu versión, corre con `-v` y abre un issue con el aviso.

## Pruebas

El modo search tiene pruebas que se ejecutan contra un Grid simulado en memoria
(`tests/fake_wapi.py`) que aplica las reglas de WAPI sobre `_max_results`,
paginación, escape de regex y mayúsculas. No hace falta un Infoblox real. CI las
ejecuta en cada push.

```bash
pip install -r requirements.txt pytest
python -m pytest -v
```

## Publicar versiones

Las versiones se publican solas. Para sacar una nueva:

1. Sube `__version__` en `infoblox_audit.py` (p. ej. `1.0.2`) y haz push a `main`.
2. Cuando el CI pasa, el workflow `publish.yml` ve que el tag `v1.0.2` no existe todavía,
   publica el paquete en [PyPI](https://pypi.org/project/infoblox-audit/) con Trusted
   Publishing y luego crea el tag `v1.0.2` y el release de GitHub con notas automáticas.

Un push que no cambia la versión no publica nada. Para reintentar una publicación
fallida, ejecuta a mano el workflow *Publicar en PyPI* desde la pestaña Actions sobre `main`.

## Licencia

MIT
