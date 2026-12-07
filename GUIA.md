# Guía de uso de infoblox-audit

[English](GUIDE.md) | **Español**

Esta guía explica cada modo y cada opción con ejemplos. La herramienta está en inglés
(ayuda, mensajes y columnas) y esta guía en español. Las salidas son reales: se
capturaron contra un WAPI simulado con datos de prueba (Grid "Peski-Grid"). Lo recortado
se marca con `…`.

1. [Instalar y conectar](#1-instalar-y-conectar)
2. [Modo interactivo](#2-modo-interactivo)
3. [Opciones comunes](#3-opciones-comunes)
4. [search: búsqueda, hostfile y --type](#4-search)
5. [info](#5-info)
6. [structure](#6-structure)
7. [ipam](#7-ipam)
8. [dhcp](#8-dhcp)
9. [dns](#9-dns)
10. [audit](#10-audit)
11. [report](#11-report)
12. [Cómo se combinan las opciones](#12-cómo-se-combinan-las-opciones)
13. [Recetas rápidas y problemas comunes](#13-recetas-rápidas-y-problemas-comunes)

---

## 1. Instalar y conectar

```bash
pip install infoblox-audit          # instala el comando infoblox-audit
# o desde el código: pip install -r requirements.txt && python infoblox_audit.py ...
```

Hay tres formas de decirle a qué Grid conectarse y con qué usuario:

```bash
# a) Opciones (si falta el usuario o la contraseña, los pide)
infoblox-audit info --url gm.peski.mx -u auditor_ro

# b) Variables de entorno
export INFOBLOX_URL=gm.peski.mx
export INFOBLOX_USER=auditor_ro
infoblox-audit info                 # pide la contraseña sin mostrarla

# c) Archivo ~/.infoblox.ini (copia infoblox.ini.example y haz chmod 600)
```

Si pones `--url gm.peski.mx`, la herramienta agrega `https://` sola. También acepta la URL
completa (`https://gm.peski.mx`).

**Sobre `-p/--password`:**
- `-p` solo, sin valor, obliga a pedir la contraseña aunque exista `INFOBLOX_PASSWORD`.
- `-p MiClave` funciona, pero la clave queda en el historial del shell y la ve cualquiera
  que liste los procesos. Mejor usa el prompt o la variable.

La herramienta solo hace consultas `GET`: nunca cambia nada en el Grid.

---

## 2. Modo interactivo

Si corres la herramienta **sin comando**, entra en modo interactivo:

1. Pide lo que falte: URL, usuario y contraseña.
2. Se conecta una sola vez.
3. Pregunta el modo y las opciones de ese modo.
4. Muestra el resultado y vuelve a preguntar el modo. Sales con `quit` o con Ctrl+C.

```
$ infoblox-audit --url gm.peski.mx
infoblox-audit 1.0.2 · interactive mode (type 'quit' or press Ctrl+C to exit)
Username: auditor_ro
Password:
Connected to https://gm.peski.mx · WAPI v2.12.3

Mode [search, structure, ipam, dhcp, dns, audit, report, info, quit] [search]: search
Query: FQDN, IP, MAC or text (several separated by spaces), or @file for a hostfile: aabb.ccdd.ee01 10.20.30.40
Type filter (all, dns, ipam, dhcp) [all]: dhcp
Also use WAPI Global Search? (y/N) [n]:
infoblox-audit · search · https://gm.peski.mx · WAPI v2.12.3

Results for 2 entries (4)
+--------+----------------+------------+--------------------+--------------------+-------------------+---------------------------------+---------+
| Type   | Query          | Name       | Object             | Matched property   | Matched Value     | IP Address / Date               | View    |
|--------+----------------+------------+--------------------+--------------------+-------------------+---------------------------------+---------|
| DHCP   | aabb.ccdd.ee01 | impresora  | Fixed Address      | MAC Address        | aa:bb:cc:dd:ee:01 | 10.20.30.5                      | default |
| DHCP   | aabb.ccdd.ee01 | srv        | Fixed Address      | MAC Address        | aa:bb:cc:dd:ee:01 | 10.50.0.5                       | default |
| DHCP   | aabb.ccdd.ee01 | peskicorp  | DHCP Lease         | MAC Address        | aa:bb:cc:dd:ee:01 | 10.20.30.120 (2025-12-06 05:46) | default |
| DHCP   | aabb.ccdd.ee01 | permitidos | MAC Filter Address | MAC Address        | aa:bb:cc:dd:ee:01 |                                 |         |
+--------+----------------+------------+--------------------+--------------------+-------------------+---------------------------------+---------+
…
Mode [search, structure, ipam, dhcp, dns, audit, report, info, quit] [search]: quit
```

Lo que pregunta cada modo (Enter acepta el valor entre corchetes):

| Modo | Preguntas |
|---|---|
| search | Entradas separadas por espacio, o `@archivo` para un hostfile; filtro de tipo; si usar el Global Search |
| structure | Profundidad de contenedores |
| ipam | Utilización mínima; regex de filtro |
| dhcp | Utilización mínima de rangos; si listar fixed addresses; si incluir resumen de leases |
| dns | Regex de zonas; zona cuyos registros listar |
| audit | Áreas (grid, dns, ipam, dhcp); severidad mínima |
| report | Carpeta de salida |
| info | Nada |

Las opciones comunes que pongas al arrancar (`--view`, `--network-view`, `--format`,
`--width`, `--table-style`…) se aplican a todos los modos de la sesión. Por ejemplo,
`infoblox-audit --url gm.peski.mx --view default --table-style github`.

---

## 3. Opciones comunes

Sirven en todos los comandos y van antes o después del comando:
`infoblox-audit --url X search …` e `infoblox-audit search … --url X` hacen lo mismo.

| Opción | Qué hace | Cuándo usarla |
|---|---|---|
| `--url URL` | Grid Master | Siempre, salvo que esté en `INFOBLOX_URL` o en el INI |
| `-u, --user` | Usuario WAPI | Si no está en `INFOBLOX_USER` |
| `-p, --password [CLAVE]` | Contraseña; sin valor, la pide | Ver la nota de seguridad en la sección 1 |
| `--wapi-version V` | Fija la versión WAPI (def. `auto`) | Casi nunca: `auto` elige la más alta del Grid |
| `--config ARCHIVO` | INI alterno (def. `~/.infoblox.ini`) | Un INI por Grid |
| `-k, --insecure` | No valida el certificado TLS | Solo laboratorio; en producción usa `INFOBLOX_CA_BUNDLE` |
| `--timeout S` | Segundos por petición (def. 60) | Grids grandes o enlaces lentos |
| `--view VISTA` | Limita lo de DNS a una vista | Vistas interna/externa |
| `--network-view NV` | Limita IPAM/DHCP a un network view | Varios network views |
| `--format table\|json\|csv` | Formato de salida | `json` para scripts, `csv` para Excel |
| `-o, --output` | Archivo JSON o carpeta CSV (`-` = pantalla) | Junto con `--format` |
| `--limit N` | Máximo de objetos **por tipo** (def. 100000) | Pruebas rápidas |
| `--width N` | Ancho máximo de columna (def. 50; 0 = sin límite) | Tablas muy anchas, o para ver textos completos |
| `--table-style ESTILO` | Estilo de tabulate | `psql` (def.), `grid`, `github` (para pegar en Markdown), `simple`, `fancy_grid`, `plain` |
| `--no-progress` | Oculta la barra de progreso | En scripts o al grabar la terminal (la barra solo se dibuja en una terminal, por stderr) |
| `-v, --verbose` | Detalle de WAPI y consultas fallidas | Cuando algo sale vacío o raro |

Ejemplo de `--table-style github`:

```
$ infoblox-audit search 10.20.30.40 --table-style github
| Type   | Name                     | Object       | Matched property   | Matched Value   | IP Address / Date   | Comment         | View    |
|--------|--------------------------|--------------|--------------------|-----------------|---------------------|-----------------|---------|
| DNS    | peskicorp.peski.mx       | A Record     | IPv4 Address       | 10.20.30.40     | 10.20.30.40         |                 | default |
…
```

---

## 4. search

Busca todo lo relacionado con una o varias entradas. Detecta solo de qué tipo es cada una:

| Entrada | Se detecta como | Qué consulta |
|---|---|---|
| `peskicorp.peski.mx` | `fqdn` | Registros A, AAAA, Host, CNAME, PTR, MX, TXT y SRV, la zona y los leases por hostname; luego sigue cada IP encontrada |
| `10.20.30.40` o una IPv6 | `ip` | Estado IPAM, A/AAAA, Host, PTR, fixed address, lease y la red que la contiene |
| `aa:bb:cc:dd:ee:01`, `AA-BB-…`, `aabb.ccdd.ee01`, `aabbccddee01` | `mac` | Fixed addresses, leases, IPAM, Host records y filtros MAC; luego sigue cada IP encontrada |
| `00:50:56` | `mac_prefix` | Fixed addresses, leases y filtros MAC cuya MAC empieza así (por ejemplo, el OUI de un fabricante) |
| `peskicorp` (sin punto) | `text` | Global Search de WAPI |

| Opción | Qué hace |
|---|---|
| `ENTRADA …` | Una o varias entradas separadas por espacio |
| `-hf, --hostfile ARCHIVO` | Lee las entradas de un archivo (`-` = stdin). Se puede combinar con entradas sueltas |
| `-t, --type dns,ipam,dhcp` | Solo esos apartados. También se salta sus consultas, así que va más rápido |
| `--global` | Agrega el Global Search de WAPI, que revisa todos los objetos |
| `--no-fallback` | No usar el Global Search cuando las consultas específicas de una entrada no encuentran nada |
| `--regex` | Trata las entradas como expresión regular (con texto o `--global`) |
| `--no-follow` | Con una MAC, no sigue las IPs encontradas |
| `--details` | Después de la tabla imprime todos los campos de cada objeto |
| `--layout gui\|classic` | `gui` (def.): columnas del Global Search del GUI. `classic`: Type, Object type, Name, Value, View |

### Columnas

| Columna | Qué es |
|---|---|
| **Type** | Apartado donde salió la línea: `DNS`, `IPAM` o `DHCP` |
| **Query** | Entrada que encontró la línea (solo aparece con varias entradas) |
| Name | Nombre del objeto |
| Object | Tipo de objeto como lo nombra el GUI: A Record, Fixed Address, DHCP Lease… |
| Matched property / Matched Value | Campo del objeto que coincidió y su valor. `Contains the IP` = la red que contiene la IP; `Related` = salió por seguir una IP |
| IP Address / Date | IP del objeto y, si tiene, la fecha (p. ej. el fin de un lease) en tu hora local |
| Comment, View | Comentario y vista DNS o network view |

### Hostfile

Reglas del archivo:

- Una entrada por línea.
- `#` inicia un comentario y las líneas vacías se ignoran.
- Si una línea tiene varias palabras, cada una cuenta como entrada, así que el formato de
  `/etc/hosts` funciona tal cual.
- Se ignoran `localhost` y las direcciones loopback o multicast.
- Las entradas repetidas se buscan una sola vez.

```
$ cat hosts.txt
# servidores
peskicorp.peski.mx
10.20.30.40   # ip
aa:bb:cc:dd:ee:01
127.0.0.1 localhost
```

```
$ infoblox-audit search -hf hosts.txt
Results for 3 entries (16)
+--------+--------------------+--------------------------+--------------------+--------------------+--------------------+---------------------------------+-----------------+---------+
| Type   | Query              | Name                     | Object             | Matched property   | Matched Value      | IP Address / Date               | Comment         | View    |
|--------+--------------------+--------------------------+--------------------+--------------------+--------------------+---------------------------------+-----------------+---------|
| DNS    | peskicorp.peski.mx | peskicorp.peski.mx       | A Record           | Name               | peskicorp.peski.mx | 10.20.30.40                     |                 | default |
| DNS    | peskicorp.peski.mx | 40.30.20.10.in-addr.arpa | PTR Record         | Domain Name        | peskicorp.peski.mx | 10.20.30.40                     |                 | default |
| IPAM   | peskicorp.peski.mx | peskicorp.peski.mx       | IPv4 Address       | Names              | peskicorp.peski.mx | 10.20.30.40                     |                 | default |
| IPAM   | peskicorp.peski.mx | 10.20.30.0/24            | IPv4 Network       | Contains the IP    | 10.20.30.0/24      |                                 | Usuarios piso 3 | default |
| DHCP   | peskicorp.peski.mx | peskicorp                | DHCP Lease         | Client Hostname    | peskicorp          | 10.20.30.120 (2025-12-06 05:46) |                 | default |
| DNS    | 10.20.30.40        | peskicorp.peski.mx       | A Record           | IPv4 Address       | 10.20.30.40        | 10.20.30.40                     |                 | default |
…
| DHCP   | aa:bb:cc:dd:ee:01  | permitidos               | MAC Filter Address | MAC Address        | aa:bb:cc:dd:ee:01  |                                 |                 |         |
+--------+--------------------+--------------------------+--------------------+--------------------+--------------------+---------------------------------+-----------------+---------+

Entries searched (3)
+--------------------+---------------+-----------+
| Query              | Detected as   | Results   |
|--------------------+---------------+-----------|
| peskicorp.peski.mx | fqdn          | 5         |
| 10.20.30.40        | ip            | 4         |
| aa:bb:cc:dd:ee:01  | mac           | 7         |
+--------------------+---------------+-----------+

Summary: entries=3  total=16  DNS=5  IPAM=6  DHCP=5
Completed in 4.37 s (41 WAPI queries)
```

La tabla "Entries searched" sirve para ver de un vistazo qué entradas no encontraron nada
(`Results` = 0).

Si las consultas específicas de una entrada no encuentran nada, la herramienta prueba sola el
Global Search de WAPI (coincidencia parcial en todos los tipos de objeto, como la barra de
búsqueda del Grid Manager). En ese caso el resumen muestra `global_fallback=N`. Con
`--no-fallback` se desactiva.

Mientras busca, muestra una barra de progreso verde (hecha con `rich`) por stderr (solo en una terminal, así que JSON,
CSV y pipes quedan limpios):

```
Progress : ━━━━━━━━━━━━━━━━━━━━╺━━━━━━━━━━━━━━━━━━━  50% 0:00:02 2/4 · 19 queries · web01.peski.mx
```

Al final muestra cuánto tardó y cuántas consultas WAPI hizo
(`Completed in 4.37 s (41 WAPI queries)`). Con `--format json` esa línea sale por stderr y el
JSON trae `meta.elapsed_seconds` y `meta.wapi_queries`. `--no-progress` oculta la barra.

### `--type`

El mismo hostfile, solo con DNS y DHCP:

```
$ infoblox-audit search -hf hosts.txt --type dns,dhcp
Results for 3 entries (10)
| Type   | Query              | Name                     | Object             | Matched property   | …
| DNS    | peskicorp.peski.mx | peskicorp.peski.mx       | A Record           | Name               |
| DNS    | peskicorp.peski.mx | 40.30.20.10.in-addr.arpa | PTR Record         | Domain Name        |
| DHCP   | peskicorp.peski.mx | peskicorp                | DHCP Lease         | Client Hostname    |
| DNS    | 10.20.30.40        | peskicorp.peski.mx       | A Record           | IPv4 Address       |
…
```

Con `--type dhcp` y una MAC solo salen sus fixed addresses, leases y filtros MAC. Con
`--type dns`, solo sus Host records.

### Una MAC en formato Cisco, y un OUI

```
$ infoblox-audit search 0050.569a.0102
+--------+--------------+---------------+--------------------+-------------------+---------------------+------------+---------+
| Type   | Name         | Object        | Matched property   | Matched Value     | IP Address / Date   | Comment    | View    |
|--------+--------------+---------------+--------------------+-------------------+---------------------+------------+---------|
| IPAM   | 10.50.0.0/24 | IPv4 Network  | Contains the IP    | 10.50.0.0/24      |                     | Servidores | default |
| DHCP   | vm-app01     | Fixed Address | MAC Address        | 00:50:56:9a:01:02 | 10.50.0.20          | VM VMware  | default |
+--------+--------------+---------------+--------------------+-------------------+---------------------+------------+---------+
Summary: entries=1  total=2  query_type=mac  normalized_mac=00:50:56:9a:01:02  IPAM=1  DHCP=1

$ infoblox-audit search 00:50:56          # todas las VMs VMware con reserva o lease
| DHCP   | vm-app01 | Fixed Address | MAC Address | 00:50:56:9a:01:02 | 10.50.0.20 | VM VMware | default |
```

### `--layout classic`

```
$ infoblox-audit search 10.20.30.40 --layout classic
+--------+---------------+--------------------------+-----------------------------------+---------+
| Type   | Object type   | Name                     | Value                             | View    |
|--------+---------------+--------------------------+-----------------------------------+---------|
| DNS    | record:a      | peskicorp.peski.mx       | 10.20.30.40                       | default |
| DNS    | record:ptr    | 40.30.20.10.in-addr.arpa | 10.20.30.40 -> peskicorp.peski.mx | default |
| IPAM   | ipv4address   | peskicorp.peski.mx       | 10.20.30.40 USED [A,PTR]          | default |
| IPAM   | network       | 10.20.30.0/24            | Usuarios piso 3                   | default |
+--------+---------------+--------------------------+-----------------------------------+---------+
```

Otros ejemplos:

```bash
infoblox-audit search peskicorp                           # texto: Global Search
infoblox-audit search 'peski.*corp' --global --regex
infoblox-audit search 10.20.30.40 --details               # todos los campos
cat lista.txt | infoblox-audit search -hf -               # desde stdin
infoblox-audit search -hf /etc/hosts --type dns           # ¿qué de mi /etc/hosts existe en DNS?
```

---

## 5. info

Muestra la versión WAPI, el Grid y los miembros. Conviene correrlo primero porque
confirma la conexión y los permisos. No tiene opciones propias.

```
$ infoblox-audit info
Grid members (3)
+----------------+-----------+-------------+------------+------------+------+-------------+-------+--------+----------+-------------+
| Host Name      | IPv4      | Role        | Platform   | Hardware   | HA   | NIOS        | DNS   | DHCP   | Status   | Alerts      |
|----------------+-----------+-------------+------------+------------+------+-------------+-------+--------+----------+-------------|
| gm.peski.mx    | 10.0.0.11 | Grid Master | PHYSICAL   | IB-1425    | no   | 9.0.3-50212 | off   | ?      | WORKING  |             |
| dns1.peski.mx  | 10.0.0.13 | member      | PHYSICAL   | IB-1425    | no   |             | on    | off    | WORKING  |             |
| dhcp1.peski.mx | 10.0.0.14 | member      | PHYSICAL   | IB-1425    | no   |             | off   | on     | WARNING  | DHCP=FAILED |
+----------------+-----------+-------------+------------+------------+------+-------------+-------+--------+----------+-------------+
Summary: grid=Peski-Grid  wapi_version=2.12.3  wapi_supported_versions=["1.0", "2.5", "2.10", "2.12", "2.12.3"]
```

Cómo leer la tabla:

- `?` significa que tu usuario no pudo leer esa propiedad.
- NIOS vacío: tu usuario no tiene acceso a `upgradestatus`.
- `Alerts` lista los servicios en `FAILED`, `WARNING` u `OFFLINE`.

---

## 6. structure

Árbol del Grid con tres ramas:

- **Members**
- **IPAM/DHCP**: network view, contenedor `[C]`, red `[N]` y rango `[R]`, con su % de uso
- **DNS**: vista, tipo de zona y zona

| Opción | Qué hace |
|---|---|
| `--depth N` | Niveles de contenedores a mostrar (0 = todos) |
| `--no-ranges` | Oculta los rangos DHCP |
| `--max-zones N` | Zonas por tipo y vista (def. 50; 0 = todas) |
| `--tables` | Además imprime las tablas |

```
$ infoblox-audit structure --depth 1 --no-ranges
Grid: Peski-Grid   (WAPI v2.12.3)
├── Members (3)
│   ├── gm.peski.mx 10.0.0.11 (Grid Master, PHYSICAL) services: -  status: WORKING
│   ├── dns1.peski.mx 10.0.0.13 (member, PHYSICAL) services: dns  status: WORKING
│   └── dhcp1.peski.mx 10.0.0.14 (member, PHYSICAL) services: dhcp  status: WARNING  ⚠ DHCP=FAILED
├── IPAM / DHCP: 2 network view(s), 2 containers, 5 networks, 2 ranges
│   ├── Network view: default (default)  DNS views: default, interna
│   │   ├── [C] 10.0.0.0/8 [12.0%]  # Corporativo
│   │   │   └── … 2 more object(s)
│   │   └── [N] 2001:db8::/64  # v6
│   └── Network view: lab
│       └── [N] 192.168.1.0/24 [40.0%] (disabled)  # lab
└── DNS: 3 view(s), 5 zones
    ├── DNS view: default (default)  network view: default  zones: 4
    │   ├── authoritative (2)
    │   │   ├── 30.20.10.in-addr.arpa  NS group: nsg-int
    │   │   └── peski.mx  P:dns1.peski.mx
    │   ├── delegated (1)
    │   │   └── sub.peski.mx  → ns.sub.peski.mx (1.2.3.4)
    │   └── forward (1)
    │       └── partner.com  → dns.google (8.8.8.8)
    …
```

Sin `--depth` se ve el árbol completo, con los rangos y su servidor
(`[R] 10.20.30.100 - 10.20.30.200 [97.0%]  FAILOVER: fo-cdmx`).

---

## 7. ipam

| Opción | Qué hace |
|---|---|
| `--min-util N` | Solo objetos con utilización ≥ N % |
| `--filter REGEX` | Regex sobre cualquier columna: red, comentario, EA, miembro |
| `--no-containers` | Solo redes |

```
$ infoblox-audit ipam --min-util 80 --no-containers
Containers and networks (2)
+---------+---------------+----------------+----------+---------------+----------------+------------+-----------------+-----------+
| Kind    | Network       | Network View   | Util %   | DHCP Util %   | DHCP Members   | Disabled   | Comment         | EA        |
|---------+---------------+----------------+----------+---------------+----------------+------------+-----------------+-----------|
| network | 10.20.30.0/24 | default        | 93.5     |               | dhcp1.peski.mx |            | Usuarios piso 3 | Site=CDMX |
| network | 10.50.0.0/24  | default        | 82.0     |               | dhcp1.peski.mx |            | Servidores      |           |
+---------+---------------+----------------+----------+---------------+----------------+------------+-----------------+-----------+
```

```bash
infoblox-audit ipam --filter CDMX                    # comentario o EA con CDMX
infoblox-audit ipam --filter '^10\.20\.'             # redes 10.20.x
infoblox-audit ipam --filter 'Site=(CDMX|MTY)'
```

---

## 8. dhcp

| Opción | Qué hace |
|---|---|
| `--min-util N` | Solo rangos con utilización ≥ N % |
| `--fixed` | Lista todas las fixed addresses |
| `--leases` | Resumen de leases por red y estado |
| `--lease-limit N` | Máximo de leases a leer (def. 50000) |

```
$ infoblox-audit dhcp --min-util 90
Members and DHCP service (3)
| Host Name      | IPv4      | DHCP   | Status   | Alerts      |
| dhcp1.peski.mx | 10.0.0.14 | on     | WARNING  | DHCP=FAILED |
…
DHCP ranges (1)
+-----------------------------+---------------+----------------+--------+-------------------+----------+------------+-----------+
| Range                       | Network       | Network View   | Name   | Server            | Util %   | Disabled   | Comment   |
|-----------------------------+---------------+----------------+--------+-------------------+----------+------------+-----------|
| 10.20.30.100 - 10.20.30.200 | 10.20.30.0/24 | default        |        | FAILOVER: fo-cdmx | 97.0     |            |           |
+-----------------------------+---------------+----------------+--------+-------------------+----------+------------+-----------+

Failover associations (1)
| fo-cdmx | dhcp1.peski.mx | dhcp2.peski.mx | 128 | | |
…
Fixed addresses per network (2)
| default        | 10.20.30.0/24 | 1 |
| default        | 10.50.0.0/24  | 2 |
```

`Server = NONE` indica un rango que nadie sirve; `audit` lo marca como WARN.

---

## 9. dns

| Opción | Qué hace |
|---|---|
| `--filter REGEX` | Solo zonas cuyo nombre coincide |
| `--zone ZONA` | Lista los registros de la zona |
| `--count-records` | Cuenta registros por zona autoritativa (lento si hay muchas) |

```
$ infoblox-audit dns --filter peski
DNS zones (2)
+---------------+--------------+---------+----------+-----------------------------+------------+------------+-----------+
| Zone Type     | FQDN         | View    | Format   | Servers                     | NS Group   | Disabled   | Comment   |
|---------------+--------------+---------+----------+-----------------------------+------------+------------+-----------|
| authoritative | peski.mx     | default | FORWARD  | P:dns1.peski.mx             |            |            |           |
| delegated     | sub.peski.mx | default |          | → ns.sub.peski.mx (1.2.3.4) |            |            |           |
+---------------+--------------+---------+----------+-----------------------------+------------+------------+-----------+
```

```bash
infoblox-audit dns --zone peski.mx --view default    # registros de la zona en esa vista
infoblox-audit dns --view interna --filter 'in-addr\.arpa$' --count-records
```

---

## 10. audit

Hallazgos con severidad CRIT, WARN o INFO. La primera columna, `Type`, dice el área:
GRID, IPAM, DHCP o DNS.

| Opción | Qué hace |
|---|---|
| `-t, --type grid,dns,ipam,dhcp` | Solo los chequeos de esas áreas |
| `--min-severity CRIT\|WARN\|INFO` | Solo esa severidad o mayor |
| `--warn N` / `--crit N` | Umbrales de utilización (def. 80 / 90) |
| `--deep`, `--deep-max N` | Busca conflictos de IP red por red (lento) |

```
$ infoblox-audit audit --min-severity WARN
Findings (7)
+--------+------------+----------------------------------+-----------------------------+---------+-----------------------+
| Type   | Severity   | Check                            | Object                      | View    | Detail                |
|--------+------------+----------------------------------+-----------------------------+---------+-----------------------|
| DHCP   | CRIT       | DHCP range almost exhausted      | 10.20.30.100 - 10.20.30.200 | default | utilization 97.0%     |
| GRID   | CRIT       | Service problem                  | dhcp1.peski.mx              |         | DHCP=FAILED           |
| IPAM   | CRIT       | Network almost full              | 10.20.30.0/24               | default | utilization 93.5%     |
| DHCP   | WARN       | Duplicate MAC in fixed addresses | aa:bb:cc:dd:ee:01           | default | 10.20.30.5, 10.50.0.5 |
| DHCP   | WARN       | Range without DHCP server        | 10.20.31.10 - 10.20.31.50   | default | no member serves it   |
| GRID   | WARN       | Member with warnings             | dhcp1.peski.mx              |         | NODE_STATUS=WARNING   |
| IPAM   | WARN       | High network utilization         | 10.50.0.0/24                | default | utilization 82.0%     |
+--------+------------+----------------------------------+-----------------------------+---------+-----------------------+
…
Summary: CRIT=3  WARN=4  INFO=0

$ infoblox-audit audit --type dns
| DNS    | INFO       | DNS view without zones   | vacia       |         |                             |
| DNS    | INFO       | Disabled zone            | huerfana.mx | interna | authoritative               |
| DNS    | INFO       | Zone without secondaries | peski.mx    | default | single authoritative server |
```

El README lista todos los chequeos.

---

## 11. report

Corre todo y lo guarda en una carpeta. Acepta las opciones de `audit` (`--type`, `--warn`,
`--crit`, `--deep`), además de `--leases` y `--out CARPETA`.

```
$ infoblox-audit report --out ./reporte
Report written to ./reporte/ (report.html, infoblox_audit.json, structure.txt, *.csv)
```

La carpeta contiene:

- `report.html`: tarjetas resumen, hallazgos, árbol y tablas que se pueden filtrar y ordenar.
- `infoblox_audit.json`: todo en JSON.
- `structure.txt`: el árbol de `structure`.
- Un CSV por tabla.

---

## 12. Cómo se combinan las opciones

- **`--view` y `--network-view` con `search`**:
  - `--view` limita los registros DNS (A, PTR, Host…) a una vista.
  - `--network-view` limita IPAM y DHCP.
  - Se pueden usar juntas: `infoblox-audit search -hf hosts.txt --view interna --network-view default`.
- **`--type` y `--view`** también suman: `search -hf hosts.txt --type dns --view externa`
  busca solo en DNS y solo en la vista externa.
- **`--format json`**:
  - Sin `-o`, o con `-o -`, imprime el JSON en pantalla para encadenar con `jq`.
  - Con `-o archivo.json` lo guarda y crea la carpeta si no existe.
  - Siempre trae `meta`, `summary` y `sections`. `search` agrega `results` con todos los
    campos de cada objeto y `audit` agrega `findings`.
  ```bash
  infoblox-audit search -hf hosts.txt --format json | jq -r '.sections.results[] | select(.type=="DNS") | .name'
  infoblox-audit audit --format json | jq '.findings[] | select(.severity=="CRIT")'
  ```
- **`--format csv -o carpeta`**: escribe un CSV por tabla, por ejemplo
  `search_results.csv` y `search_entries.csv`. Usan los mismos encabezados que la tabla y
  van en UTF-8 con BOM para que Excel abra bien los acentos.
- **`--filter`** (en `ipam` sobre todas las columnas, en `dns` sobre el nombre de zona) se
  aplica después de `--network-view`, `--view` y `--min-util`, así que todos suman:
  `ipam --network-view default --filter CDMX --min-util 80 --format csv -o cdmx`.

| Filtro | info | structure | ipam | dhcp | dns | search | audit | report |
|---|---|---|---|---|---|---|---|---|
| `--view` | | DNS | | | sí | DNS | DNS | DNS |
| `--network-view` | | IPAM | sí | sí | | IPAM/DHCP | IPAM/DHCP | IPAM/DHCP |
| `--type` | | | | | | dns/ipam/dhcp | grid/dns/ipam/dhcp | grid/dns/ipam/dhcp |
| `--filter` | | | sí | | zonas | | | |
| `--min-util` | | | sí | rangos | | | | |

---

## 13. Recetas rápidas y problemas comunes

| Quiero… | Comando |
|---|---|
| Probar conexión y versión | `infoblox-audit info --url gm -u usuario` |
| Trabajar sin escribir comandos | `infoblox-audit --url gm` |
| Revisar una lista de equipos | `infoblox-audit search -hf equipos.txt` |
| Ver qué equipos de la lista no existen | `search -hf equipos.txt` y revisar `Results = 0` en "Entries searched" |
| Solo DNS de una lista | `search -hf equipos.txt --type dns` |
| Dónde está una MAC | `search 0050.569a.0102` |
| Redes que se están llenando | `ipam --min-util 80 --no-containers` |
| Solo lo urgente de DHCP | `audit --type dhcp --min-severity CRIT` |
| Reporte para entregar | `report --out auditoria_$(date +%F)` |
| Pegar una tabla en un ticket o en Markdown | agrega `--table-style github` |

| Síntoma | Causa y solución |
|---|---|
| `Authentication failed (401)` | Usuario o contraseña incorrectos, o el usuario no tiene permiso de API |
| `TLS error` | Certificado de CA interna: `export INFOBLOX_CA_BUNDLE=/ruta/ca.pem`; en laboratorio, `-k` |
| `Missing user` en un script | Sin terminal no puede preguntar: pasa `-u` o `INFOBLOX_USER` |
| `N query(ies) failed` | Una consulta falló (por permisos o por la versión). El resto es válido; `-v` muestra cuál |
| Columna vacía | Tu versión WAPI no tiene ese campo; `-v` lo indica |
| Muy lento | Usa `--type`, `--view` / `--network-view` o `--limit`; evita `--count-records`, `--leases` y `--deep` |
