# Guía de uso de infoblox_audit

Esta guía explica cada comando y cada opción con un ejemplo. Las salidas son reales,
capturadas contra un WAPI simulado con datos de prueba (Grid "Peski-Grid"). En tu Grid
verás tus propios datos. Las salidas largas están recortadas y lo recortado se marca con `…`.

Contenido:

1. [Antes de empezar](#1-antes-de-empezar)
2. [Opciones comunes (sirven en todos los comandos)](#2-opciones-comunes)
3. [info](#3-info)
4. [structure](#4-structure)
5. [ipam](#5-ipam)
6. [dhcp](#6-dhcp)
7. [dns](#7-dns)
8. [search](#8-search)
9. [audit](#9-audit)
10. [report](#10-report)
11. [Cómo se combinan las opciones](#11-cómo-se-combinan-las-opciones)
12. [Recetas rápidas](#12-recetas-rápidas)
13. [Problemas comunes](#13-problemas-comunes)

---

## 1. Antes de empezar

```bash
pip install -r requirements.txt
export INFOBLOX_HOST=gm.tuempresa.local
export INFOBLOX_USER=auditor_ro
python infoblox_audit.py info          # pide la contraseña sin mostrarla
```

La forma general es siempre:

```
python infoblox_audit.py COMANDO [argumentos del comando] [opciones comunes]
```

Las opciones van **después** del comando: `infoblox_audit.py ipam --min-util 80`
funciona, pero `infoblox_audit.py --min-util 80 ipam` no. Para ver la ayuda de cualquier
comando usa `-h`:

```
$ python infoblox_audit.py --help
usage: infoblox_audit [-h] [--version] COMANDO ...

    info       Versión WAPI, Grid y miembros
    structure  Árbol completo del Grid
    ipam       Redes y contenedores
    dhcp       Rangos, failover, fixed, leases
    dns        Vistas, zonas, NS groups, registros
    search     Búsqueda por FQDN, IP, MAC o texto
    audit      Hallazgos de auditoría
    report     Reporte completo HTML/JSON/CSV
```

La herramienta solo hace consultas `GET`, así que nunca cambia nada en el Grid.

---

## 2. Opciones comunes

Todas se pueden usar con cualquier comando.

### Conexión

| Opción | Qué hace | Cuándo usarla |
|---|---|---|
| `--host HOST` | Grid Master al que se conecta | Si no definiste `INFOBLOX_HOST` o quieres apuntar a otro Grid (p. ej. laboratorio) |
| `--user USER` | Usuario WAPI | Para usar otro usuario sin tocar tus variables |
| `--wapi-version V` | Versión WAPI (`2.12`, `2.5`… o `auto`) | Normalmente nunca: `auto` elige la más alta que soporta tu Grid. Úsala si quieres fijar una versión |
| `--config ARCHIVO` | Archivo INI alterno (def. `~/.infoblox.ini`) | Si tienes varios Grids, un INI por Grid |
| `--insecure` | No verifica el certificado TLS | Solo en laboratorio con certificado autofirmado. En producción usa `INFOBLOX_CA_BUNDLE` |
| `--timeout S` | Segundos de espera por petición (def. 60) | Grids grandes o enlaces lentos: `--timeout 180` |

La configuración se toma en este orden: argumento, luego variable de entorno
(`INFOBLOX_HOST`, `INFOBLOX_USER`, `INFOBLOX_PASSWORD`, `INFOBLOX_WAPI_VERSION`,
`INFOBLOX_CA_BUNDLE`, `INFOBLOX_VERIFY_SSL`, `INFOBLOX_TIMEOUT`) y al final `~/.infoblox.ini`.

Ejemplo con una versión que el Grid no tiene: la herramienta baja a la más cercana y avisa.

```
$ python infoblox_audit.py info --wapi-version 2.7
[aviso] El Grid no soporta WAPI v2.7; se usa v2.5
infoblox_audit · info · http://127.0.0.1:8899 · WAPI v2.5
…
```

Ejemplo con otro Grid y su propio INI:

```bash
python infoblox_audit.py info --config ~/.infoblox-lab.ini
python infoblox_audit.py info --host gm-lab.local --user admin_ro --insecure
```

### Filtros y salida

| Opción | Qué hace | Cuándo usarla |
|---|---|---|
| `--view VISTA` | Limita lo de **DNS** a una vista (registros, zonas) | Si tienes vistas interna/externa y solo te interesa una |
| `--network-view NV` | Limita lo de **IPAM/DHCP** a un network view | Si tienes varios network views (p. ej. por cliente o por laboratorio) |
| `--format table\|json\|csv` | Formato de salida (def. `table`) | `json` para scripts o para guardar evidencia, `csv` para Excel |
| `-o, --output` | Destino: archivo para JSON, carpeta para CSV, `-` = pantalla | Junto con `--format` |
| `--limit N` | Máximo de objetos **por tipo** de objeto (def. 100000) | Pruebas rápidas en Grids enormes |
| `--width N` | Ancho máximo de cada columna en tabla (def. 50) | Si la tabla no cabe en tu terminal, o para ver textos completos (`--width 200`) |
| `-v, --verbose` | Muestra qué hace con WAPI y los errores | Cuando algo sale vacío o raro |

Ejemplo de `-v`. Muestra los campos que tu versión WAPI no tiene y que la herramienta omitió:

```
$ python infoblox_audit.py info -v
[wapi] upgradestatus: campos no soportados ignorados: ['grid_state']
[wapi] member: campos no soportados ignorados: ['ipv6_setting', 'master_candidate', 'enable_ha', …]
infoblox_audit · info · http://127.0.0.1:8899 · WAPI v2.12.3
…
```

Ejemplo de `--width`. Las columnas se cortan con `…`:

```
$ python infoblox_audit.py search peskicorp.peski.mx --width 20
Name                  Type          Matched property  Matched Value       …
--------------------  ------------  ----------------  ------------------
peskicorp.peski.mx    A Record      Name              peskicorp.peski.mx
40.30.20.10.in-addr…  PTR Record    Domain Name       peskicorp.peski.mx
…
```

Ejemplo de `--limit`. Aplica a cada tipo por separado: aquí trae 2 redes IPv4 **y** la red
IPv6, porque son tipos distintos.

```
$ python infoblox_audit.py ipam --limit 2 --no-containers
== Contenedores y redes (3) ==
TIPO      NETWORK        NETWORK_VIEW  UTIL_%  …
network   10.20.30.0/24  default       93.5
network   10.20.31.0/24  default       0.0
network6  2001:db8::/64  default
```

---

## 3. info

Muestra la versión WAPI elegida, el nombre del Grid y los miembros: IP, rol, plataforma,
hardware, HA, versión NIOS, si DNS/DHCP están encendidos, estado del nodo y servicios con
falla. Es el primer comando que conviene correr, porque confirma conexión y permisos.

No tiene opciones propias.

```
$ python infoblox_audit.py info
infoblox_audit · info · http://127.0.0.1:8899 · WAPI v2.12.3

== Miembros del Grid (3) ==
HOST_NAME       IPV4       ROL          PLATAFORMA  HARDWARE  HA  NIOS         DNS  DHCP  ESTADO   ALERTAS
--------------  ---------  -----------  ----------  --------  --  -----------  ---  ----  -------  -----------
gm.peski.mx     10.0.0.11  Grid Master  PHYSICAL    IB-1425   no  9.0.3-50212  off  ?     WORKING
dns1.peski.mx   10.0.0.13  member       PHYSICAL    IB-1425   no               on   off   WORKING
dhcp1.peski.mx  10.0.0.14  member       PHYSICAL    IB-1425   no               off  on    WARNING  DHCP=FAILED

Resumen: grid=Peski-Grid  wapi_version=2.12.3  wapi_supported_versions=["1.0", "2.5", "2.10", "2.12", "2.12.3"]
```

Cómo leerlo:

- `?` en DNS/DHCP significa que el usuario no pudo leer esa propiedad del miembro.
- NIOS vacío: tu usuario no tiene acceso al objeto `upgradestatus`.
- `ALERTAS` lista los servicios en `FAILED`, `WARNING` u `OFFLINE`.

---

## 4. structure

Dibuja el árbol del Grid en tres ramas:

- **Miembros**
- **IPAM/DHCP**: network view, contenedor `[C]`, red `[N]` y rango `[R]`, con su % de uso
- **DNS**: vista, tipo de zona y zona

Las redes se anidan por CIDR dentro de su contenedor.

| Opción | Qué hace |
|---|---|
| `--depth N` | Cuántos niveles de contenedores mostrar (0 = todos). Lo que queda oculto se resume como "… N objeto(s) más" |
| `--no-ranges` | No muestra los rangos DHCP dentro de las redes |
| `--max-zones N` | Zonas a listar por tipo y vista (def. 50, 0 = todas) |
| `--tables` | Además del árbol, imprime las tablas de miembros, redes, rangos, vistas y zonas |

Árbol completo:

```
$ python infoblox_audit.py structure
Grid: Peski-Grid   (WAPI v2.12.3)
├── Miembros (3)
│   ├── gm.peski.mx 10.0.0.11 (Grid Master, PHYSICAL) servicios: -  estado: WORKING
│   ├── dns1.peski.mx 10.0.0.13 (member, PHYSICAL) servicios: dns  estado: WORKING
│   └── dhcp1.peski.mx 10.0.0.14 (member, PHYSICAL) servicios: dhcp  estado: WARNING  ⚠ DHCP=FAILED
├── IPAM / DHCP: 2 network view(s), 2 contenedores, 5 redes, 2 rangos
│   ├── Network view: default (default)  vistas DNS: default, interna
│   │   ├── [C] 10.0.0.0/8 [12.0%]  # Corporativo
│   │   │   ├── [C] 10.20.0.0/16 [30.0%]  # CDMX
│   │   │   │   ├── [N] 10.20.30.0/24 [93.5%]  dhcp: dhcp1.peski.mx  # Usuarios piso 3
│   │   │   │   │   └── [R] 10.20.30.100 - 10.20.30.200 [97.0%]  FAILOVER: fo-cdmx
│   │   │   │   └── [N] 10.20.31.0/24 [0.0%]
│   │   │   │       └── [R] 10.20.31.10 - 10.20.31.50  NONE
│   │   │   └── [N] 10.50.0.0/24 [82.0%]  dhcp: dhcp1.peski.mx  # Servidores
│   │   └── [N] 2001:db8::/64  # v6
│   └── Network view: lab
│       └── [N] 192.168.1.0/24 [40.0%] (deshabilitada)  # lab
└── DNS: 3 vista(s), 5 zonas
    ├── Vista DNS: default (default)  network view: default  zonas: 4
    │   ├── authoritative (2)
    │   │   ├── 30.20.10.in-addr.arpa  NS group: nsg-int
    │   │   └── peski.mx  P:dns1.peski.mx
    │   ├── delegated (1)
    │   │   └── sub.peski.mx  → ns.sub.peski.mx (1.2.3.4)
    │   └── forward (1)
    │       └── partner.com  → dns.google (8.8.8.8)
    ├── Vista DNS: interna  network view: default  zonas: 1
    │   └── authoritative (1)
    │       └── huerfana.mx   (deshabilitada)
    └── Vista DNS: vacia  network view: lab  zonas: 0
```

En las zonas, `P:` es el primario y `S:` el secundario; `(ext)` indica un servidor externo al Grid.

Vista resumida, solo el primer nivel y sin rangos. Útil en Grids grandes para ver el mapa general:

```
$ python infoblox_audit.py structure --depth 1 --no-ranges
…
│   ├── Network view: default (default)  vistas DNS: default, interna
│   │   ├── [C] 10.0.0.0/8 [12.0%]  # Corporativo
│   │   │   └── … 2 objeto(s) más
│   │   └── [N] 2001:db8::/64  # v6
…
```

Solo un network view y como máximo una zona por tipo:

```
$ python infoblox_audit.py structure --network-view lab --max-zones 1
├── IPAM / DHCP: 1 network view(s), 0 contenedores, 1 redes, 0 rangos
│   └── Network view: lab
│       └── [N] 192.168.1.0/24 [40.0%] (deshabilitada)  # lab
└── DNS: 3 vista(s), 5 zonas
    ├── Vista DNS: default (default)  network view: default  zonas: 4
    │   ├── authoritative (2)
    │   │   ├── 30.20.10.in-addr.arpa  NS group: nsg-int
    │   │   └── … 1 zona(s) más
…
```

`--network-view` solo filtra la rama IPAM. Para filtrar también DNS agrega `--view`, por
ejemplo `--network-view lab --view vacia`.

---

## 5. ipam

Tabla de contenedores y redes, v4 y v6, con utilización, miembros DHCP, estado, comentario y
atributos extensibles (EA), más la lista de network views.

| Opción | Qué hace |
|---|---|
| `--min-util N` | Solo objetos con utilización ≥ N % |
| `--filter REGEX` | Expresión regular sobre **cualquier columna**: red, comentario, EA, miembro… (sin distinguir mayúsculas) |
| `--no-containers` | Solo redes, sin contenedores |

Redes al 80 % o más:

```
$ python infoblox_audit.py ipam --min-util 80 --no-containers
== Contenedores y redes (2) ==
TIPO     NETWORK        NETWORK_VIEW  UTIL_%  DHCP_UTIL_%  DHCP_MEMBERS    DISABLE  COMMENT          EXTATTRS
-------  -------------  ------------  ------  -----------  --------------  -------  ---------------  ---------
network  10.20.30.0/24  default       93.5                 dhcp1.peski.mx           Usuarios piso 3  Site=CDMX
network  10.50.0.0/24   default       82.0                 dhcp1.peski.mx           Servidores
```

Todo lo que mencione "CDMX", ya sea en el comentario o en un EA:

```
$ python infoblox_audit.py ipam --filter CDMX
TIPO       NETWORK        NETWORK_VIEW  UTIL_%  …  COMMENT          EXTATTRS
container  10.20.0.0/16   default       30.0       CDMX
network    10.20.30.0/24  default       93.5       Usuarios piso 3  Site=CDMX
```

Otros ejemplos de `--filter`:

```bash
python infoblox_audit.py ipam --filter '^10\.20\.'          # redes que empiezan con 10.20.
python infoblox_audit.py ipam --filter 'Site=(CDMX|MTY)'    # EA Site con dos valores
python infoblox_audit.py ipam --filter 'dhcp1'              # redes servidas por dhcp1
```

Solo un network view:

```
$ python infoblox_audit.py ipam --network-view lab
== Contenedores y redes (1) ==
network  192.168.1.0/24  lab  40.0  …  sí  lab
== Network views (1) ==
lab   no
```

La columna `DHCP_UTIL_%` queda vacía si tu versión WAPI no tiene ese campo; `-v` lo indica.

---

## 6. dhcp

Muestra varias tablas:

- miembros y su servicio DHCP
- rangos, con su servidor o failover y % de uso
- asociaciones de failover
- shared networks
- redes con servidor DHCP
- conteo de fixed addresses por red

| Opción | Qué hace |
|---|---|
| `--min-util N` | Solo rangos con utilización ≥ N % |
| `--fixed` | Agrega la lista completa de fixed addresses (IP, MAC, nombre) |
| `--leases` | Agrega un resumen de leases por red y estado (ACTIVE, FREE, BACKUP…) |
| `--lease-limit N` | Máximo de leases a leer con `--leases` (def. 50000); avisa si se alcanzó |

```
$ python infoblox_audit.py dhcp --min-util 90
== Miembros y servicio DHCP (3) ==
HOST_NAME       IPV4       DHCP  ESTADO   ALERTAS
gm.peski.mx     10.0.0.11  ?     WORKING
dns1.peski.mx   10.0.0.13  off   WORKING
dhcp1.peski.mx  10.0.0.14  on    WARNING  DHCP=FAILED

== Rangos DHCP (1) ==
RANGO                        NETWORK        NETWORK_VIEW  NAME  SERVIDOR           UTIL_%
10.20.30.100 - 10.20.30.200  10.20.30.0/24  default             FAILOVER: fo-cdmx  97.0

== Asociaciones de failover (1) ==
NAME     PRIMARY         SECONDARY       SPLIT  MRD  COMMENT
fo-cdmx  dhcp1.peski.mx  dhcp2.peski.mx  128
…
== Fixed addresses por red (2) ==
NETWORK_VIEW  NETWORK        FIXED_ADDRESSES
default       10.20.30.0/24  1
default       10.50.0.0/24   1
```

En `SERVIDOR`, `NONE` significa que el rango no tiene quién lo sirva; `audit` lo marca como WARN.

Con `--fixed` aparece la lista de reservas:

```
$ python infoblox_audit.py dhcp --fixed
…
== Fixed addresses (3) ==
IPV4ADDR    MAC                NAME       NETWORK        NETWORK_VIEW  DISABLE  COMMENT
10.20.30.5  aa:bb:cc:dd:ee:01  impresora  10.20.30.0/24  default
10.50.0.5   aa:bb:cc:dd:ee:01  srv        10.50.0.0/24   default
10.50.0.20  00:50:56:9a:01:02  vm-app01   10.50.0.0/24   default           VM VMware
```

Con `--leases` aparece el resumen:

```
$ python infoblox_audit.py dhcp --leases
…
== Resumen de leases (1) ==
NETWORK_VIEW  NETWORK        BINDING_STATE  LEASES
default       10.20.30.0/24  ACTIVE         1
```

`--leases` puede tardar en Grids con muchos leases. Empieza con `--lease-limit 5000`.

---

## 7. dns

Muestra las vistas DNS, todas las zonas (authoritative, forward, delegated y stub, con sus
servidores o NS group) y los NS groups.

| Opción | Qué hace |
|---|---|
| `--filter REGEX` | Solo zonas cuyo nombre coincide con la expresión |
| `--zone ZONA` | Lista los registros de esa zona (objeto `allrecords`) |
| `--count-records` | Agrega una columna con cuántos registros tiene cada zona autoritativa (hace una consulta por zona; lento si hay muchas) |

```
$ python infoblox_audit.py dns --filter peski
== Zonas DNS (2) ==
TIPO           FQDN          VIEW     FORMATO  SERVIDORES                   NS_GROUP
authoritative  peski.mx      default  FORWARD  P:dns1.peski.mx
delegated      sub.peski.mx  default           → ns.sub.peski.mx (1.2.3.4)
…
```

Registros de una zona en una vista concreta:

```
$ python infoblox_audit.py dns --zone peski.mx --view default
== Vistas DNS (1) ==
default  default  sí
…
== Registros de peski.mx (1) ==
NAME  TYPE      ADDRESS      TTL  VIEW     DISABLED  COMMENT
www   record:a  10.20.30.40       default
```

Conteo de registros por zona:

```
$ python infoblox_audit.py dns --count-records
TIPO           FQDN                   VIEW     …  REGISTROS
authoritative  peski.mx               default     1
authoritative  30.20.10.in-addr.arpa  default     0
authoritative  huerfana.mx            interna     0
…
```

Si la misma zona existe en varias vistas, usa `--zone` junto con `--view`. Sin `--view` trae
los registros de esa zona en todas las vistas.

---

## 8. search

Busca todo lo relacionado con lo que escribas. El tipo de búsqueda se detecta solo:

| Escribes | Detecta | Qué consulta |
|---|---|---|
| `peskicorp.peski.mx` | FQDN | Registros A, AAAA, Host, CNAME, PTR, MX, TXT, SRV, zona y leases por hostname. Luego sigue cada IP encontrada |
| `10.20.30.40` o IPv6 | IP | Estado IPAM, A/AAAA, Host, PTR, fixed address, lease y la red que la contiene |
| `aa:bb:cc:dd:ee:01`, `AA-BB-…`, `aabb.ccdd.ee01`, `aabbccddee01` | MAC | Fixed addresses, leases, IPAM, Host records y filtros MAC. Luego sigue cada IP encontrada |
| `00:50:56` | MAC parcial / OUI | Fixed addresses, leases y filtros MAC cuya MAC empieza así |
| `peskicorp` (sin punto) | Texto | Global Search de WAPI |

| Opción | Qué hace |
|---|---|
| `--global` | Además lanza el Global Search de WAPI (objeto `search`), que revisa todos los objetos. Agrega lo que las consultas específicas no hayan encontrado |
| `--regex` | Trata la búsqueda como expresión regular. Va con `--global` o con texto |
| `--no-follow` | En búsquedas por MAC no sigue las IPs encontradas, así que solo muestra los objetos con esa MAC |
| `--details` | Después de la tabla imprime todos los campos de cada objeto |
| `--layout gui\|classic` | `gui` (def.): columnas del Global Search del Grid Manager. `classic`: categoría/tipo/nombre/valor/vista |

### Columnas (layout `gui`)

`Name | Type | Matched property | Matched Value | IP Address / Date | Comment | View`

- **Matched property / Matched Value**: qué campo del objeto coincidió con tu búsqueda y su valor.
- **Contiene la IP**: la red que contiene la IP encontrada.
- **Relacionado**: un objeto que salió por seguir una IP pero no contiene el texto buscado.
- **IP Address / Date**: la IP del objeto. Si el objeto tiene fecha (p. ej. el fin de un lease), se muestra entre paréntesis, en tu hora local.

### Por FQDN

```
$ python infoblox_audit.py search peskicorp.peski.mx
Name                      Type          Matched property  Matched Value       IP Address / Date                Comment          View
------------------------  ------------  ----------------  ------------------  -------------------------------  ---------------  -------
peskicorp.peski.mx        A Record      Name              peskicorp.peski.mx  10.20.30.40                                       default
40.30.20.10.in-addr.arpa  PTR Record    Domain Name       peskicorp.peski.mx  10.20.30.40                                       default
peskicorp.peski.mx        IPv4 Address  Names             peskicorp.peski.mx  10.20.30.40                                       default
10.20.30.0/24             IPv4 Network  Contiene la IP    10.20.30.0/24                                        Usuarios piso 3  default
peskicorp                 DHCP Lease    Client Hostname   peskicorp           10.20.30.120 (2025-12-06 05:46)                   default

Resumen: query=peskicorp.peski.mx  query_type=fqdn  total=5  DNS=2  IPAM=2  DHCP=1
```

### Por IP

```
$ python infoblox_audit.py search 10.20.30.40
Name                      Type          Matched property  Matched Value  IP Address / Date  Comment
peskicorp.peski.mx        A Record      IPv4 Address      10.20.30.40    10.20.30.40
40.30.20.10.in-addr.arpa  PTR Record    IPv4 Address      10.20.30.40    10.20.30.40
peskicorp.peski.mx        IPv4 Address  IP Address        10.20.30.40    10.20.30.40
10.20.30.0/24             IPv4 Network  Contiene la IP    10.20.30.0/24                     Usuarios piso 3
```

### Por MAC (formato Cisco)

```
$ python infoblox_audit.py search aabb.ccdd.ee01
Name           Type                Matched property  Matched Value      IP Address / Date
srv.peski.mx   Host Record         MAC Address       aa:bb:cc:dd:ee:01  10.50.0.5
10.20.30.0/24  IPv4 Network        Contiene la IP    10.20.30.0/24
10.50.0.0/24   IPv4 Network        Contiene la IP    10.50.0.0/24
impresora      Fixed Address       MAC Address       aa:bb:cc:dd:ee:01  10.20.30.5
srv            Fixed Address       MAC Address       aa:bb:cc:dd:ee:01  10.50.0.5
peskicorp      DHCP Lease          MAC Address       aa:bb:cc:dd:ee:01  10.20.30.120 (2025-12-06 05:46)
permitidos     MAC Filter Address  MAC Address       aa:bb:cc:dd:ee:01

Resumen: query=aabb.ccdd.ee01  query_type=mac  total=7  mac_normalizada=aa:bb:cc:dd:ee:01  …
```

La misma búsqueda con `--no-follow` quita las redes y deja solo los objetos que tienen esa MAC:

```
$ python infoblox_audit.py search aa:bb:cc:dd:ee:01 --no-follow
srv.peski.mx  Host Record         MAC Address  aa:bb:cc:dd:ee:01  10.50.0.5
impresora     Fixed Address       MAC Address  aa:bb:cc:dd:ee:01  10.20.30.5
srv           Fixed Address       MAC Address  aa:bb:cc:dd:ee:01  10.50.0.5
peskicorp     DHCP Lease          MAC Address  aa:bb:cc:dd:ee:01  10.20.30.120 (2025-12-06 05:46)
permitidos    MAC Filter Address  MAC Address  aa:bb:cc:dd:ee:01
```

### Por OUI (fabricante)

`00:50:56` es VMware. Sirve para encontrar todas las VMs con reserva o lease:

```
$ python infoblox_audit.py search 00:50:56
Name      Type           Matched property  Matched Value      IP Address / Date  Comment
vm-app01  Fixed Address  MAC Address       00:50:56:9a:01:02  10.50.0.20         VM VMware
```

### Texto libre, `--global` y `--regex`

```
$ python infoblox_audit.py search peskicorp
peskicorp.peski.mx  A Record  Name  peskicorp.peski.mx  10.20.30.40  default
Resumen: query=peskicorp  query_type=text  total=1  SEARCH=1

$ python infoblox_audit.py search 'peski.*corp' --global --regex
peskicorp.peski.mx  A Record  Name  peskicorp.peski.mx  10.20.30.40  default
```

`--global` también sirve con FQDN o IP. Primero corre las consultas específicas y después
agrega del Global Search lo que falte. Los duplicados se descartan. Puede ser lento en Grids grandes.

### `--layout classic` y `--details`

```
$ python infoblox_audit.py search 10.20.30.40 --layout classic
CATEGORIA  TIPO         NOMBRE                    VALOR                              VISTA
DNS        record:a     peskicorp.peski.mx        10.20.30.40                        default
DNS        record:ptr   40.30.20.10.in-addr.arpa  10.20.30.40 -> peskicorp.peski.mx  default
IPAM       ipv4address  peskicorp.peski.mx        10.20.30.40 USED [A,PTR]           default
IPAM       network      10.20.30.0/24             Usuarios piso 3                    default

$ python infoblox_audit.py search 10.20.30.40 --details
…(tabla)…
[record:ptr] 40.30.20.10.in-addr.arpa
{
  "name": "40.30.20.10.in-addr.arpa",
  "ptrdname": "peskicorp.peski.mx",
  "ipv4addr": "10.20.30.40",
  "view": "default"
}
…
```

---

## 9. audit

Revisa el Grid y devuelve hallazgos con severidad **CRIT**, **WARN** o **INFO**, más un
resumen por tipo. El README lista todos los chequeos.

| Opción | Qué hace |
|---|---|
| `--warn N` | Umbral de utilización para WARN (def. 80) |
| `--crit N` | Umbral de utilización para CRIT (def. 90) |
| `--min-severity CRIT\|WARN\|INFO` | Muestra solo esa severidad o mayor |
| `--deep` | Además busca IPs en conflicto red por red (lento) |
| `--deep-max N` | Cuántas redes revisar con `--deep` (def. 200) |

```
$ python infoblox_audit.py audit
== Hallazgos (14) ==
SEVERITY  CHECK                            OBJ                          VIEW     DETAIL
CRIT      Rango DHCP casi agotado          10.20.30.100 - 10.20.30.200  default  utilización 97.0%
CRIT      Red casi llena                   10.20.30.0/24                default  utilización 93.5%
CRIT      Servicio con problema            dhcp1.peski.mx                        DHCP=FAILED
WARN      MAC repetida en fixed addresses  aa:bb:cc:dd:ee:01            default  10.20.30.5, 10.50.0.5
WARN      Miembro con alertas              dhcp1.peski.mx                        NODE_STATUS=WARNING
WARN      Rango sin servidor DHCP          10.20.31.10 - 10.20.31.50    default  no lo sirve ningún miembro
WARN      Red con utilización alta         10.50.0.0/24                 default  utilización 82.0%
INFO      Red DHCP sin rangos              10.50.0.0/24                 default  tiene miembro DHCP pero ningún rango…
INFO      Red deshabilitada                192.168.1.0/24               lab      lab
INFO      Red sin comentario ni EA         10.20.31.0/24                default  dificulta saber dueño/sitio
INFO      Red sin uso (0%)                 10.20.31.0/24                default  posible red huérfana…
INFO      Vista DNS sin zonas              vacia
INFO      Zona deshabilitada               huerfana.mx                  interna  authoritative
INFO      Zona sin secundarios             peski.mx                     default  un solo servidor autoritativo

== Resumen por tipo de hallazgo (14) ==
…
Resumen: CRIT=3  WARN=4  INFO=7
```

Con otros umbrales y sin los INFO:

```
$ python infoblox_audit.py audit --warn 75 --crit 95 --min-severity WARN
CRIT      Rango DHCP casi agotado          10.20.30.100 - 10.20.30.200  default  utilización 97.0%
CRIT      Servicio con problema            dhcp1.peski.mx                        DHCP=FAILED
WARN      MAC repetida en fixed addresses  aa:bb:cc:dd:ee:01            default  10.20.30.5, 10.50.0.5
WARN      Miembro con alertas              dhcp1.peski.mx                        NODE_STATUS=WARNING
WARN      Rango sin servidor DHCP          10.20.31.10 - 10.20.31.50    default  no lo sirve ningún miembro
WARN      Red con utilización alta         10.20.30.0/24                default  utilización 93.5%
WARN      Red con utilización alta         10.50.0.0/24                 default  utilización 82.0%
Resumen: CRIT=2  WARN=5  INFO=0
```

Con `--crit 95`, la red al 93.5 % baja de CRIT a WARN.

Solo lo crítico, buscando también conflictos de IP en las primeras 10 redes:

```bash
python infoblox_audit.py audit --deep --deep-max 10 --min-severity CRIT
```

---

## 10. report

Corre `info`, `structure`, `ipam`, `dhcp` (con fixed addresses), `dns` y `audit`, y guarda
todo en una carpeta. Es lo que conviene entregar como evidencia de una auditoría.

| Opción | Qué hace |
|---|---|
| `--out CARPETA` | Carpeta de salida (def. `infoblox_audit_AAAAMMDD_HHMM`) |
| `--warn`, `--crit`, `--deep`, `--deep-max` | Igual que en `audit` |
| `--leases`, `--lease-limit` | Igual que en `dhcp`: incluye el resumen de leases |

```
$ python infoblox_audit.py report --out ./reporte
Reporte escrito en ./reporte/ (reporte.html, infoblox_audit.json, estructura.txt, *.csv)

Resumen: estructura={"miembros": 3, "network_views": 2, "contenedores": 2, "redes": 5, …}  hallazgos={"CRIT": 3, "WARN": 4, "INFO": 7}  …
```

La carpeta contiene:

```
reporte.html          ← ábrelo en el navegador: tarjetas resumen, hallazgos, árbol y tablas
infoblox_audit.json    ← todo en JSON (para comparar con reportes anteriores o cargar a otra herramienta)
estructura.txt        ← el árbol de structure
findings.csv  findings_summary.csv  members.csv  networks.csv  network_views.csv
ranges.csv  failover.csv  shared_networks.csv  dhcp_members.csv  dhcp_networks.csv
fixed_addresses.csv  fixed_by_network.csv  dns_views.csv  zones.csv  ns_groups.csv
```

En el HTML puedes filtrar cada tabla escribiendo en su caja y ordenarla haciendo clic en el encabezado.

---

## 11. Cómo se combinan las opciones

### `--view` y `--network-view` con `search`

- `--view` limita los registros DNS (A, PTR, Host, CNAME…) a esa vista.
- `--network-view` limita IPAM y DHCP (ipv4address, fixed, leases, red).

Se pueden usar juntas:

```bash
python infoblox_audit.py search peskicorp.peski.mx --view default
python infoblox_audit.py search 10.20.30.40 --view interna --network-view default
python infoblox_audit.py search aa:bb:cc:dd:ee:01 --network-view lab
```

Con `--view default`, los registros DNS solo salen de esa vista. Los leases siguen
apareciendo porque pertenecen a un network view, no a una vista DNS:

```
$ python infoblox_audit.py search peskicorp.peski.mx --view default
peskicorp.peski.mx        A Record      Name             peskicorp.peski.mx  10.20.30.40  default
40.30.20.10.in-addr.arpa  PTR Record    Domain Name      peskicorp.peski.mx  10.20.30.40  default
…
peskicorp                 DHCP Lease    Client Hostname  peskicorp           10.20.30.120 (2025-12-06 05:46)  default
```

### `--format json -o`

- `--format json` sin `-o`, o con `-o -`, imprime el JSON en pantalla. Sirve para encadenar con `jq`.
- `--format json -o archivo.json` lo guarda en un archivo y crea la carpeta si no existe.

```
$ python infoblox_audit.py ipam --format json -o /tmp/g/ipam.json
JSON guardado en /tmp/g/ipam.json
```

El JSON siempre tiene la misma estructura:

```json
{
  "meta":    { "tool": "infoblox_audit 1.0.0", "command": "ipam", "grid_host": "…",
               "wapi_version": "2.12.3", "timestamp": "…", "errors": [],
               "campos_no_soportados": { "network": ["dhcp_utilization", "…"] } },
  "summary": { "network_views": 2, "objetos": 7, "redes": 5, "contenedores": 2 },
  "sections": { "networks": [ … ], "network_views": [ … ] }
}
```

`search` agrega `results` con el detalle completo de cada objeto, `audit` agrega `findings`
y `structure` agrega `tree`. Ejemplos con `jq`:

```bash
# IPs de todo lo que encontró una búsqueda
python infoblox_audit.py search peskicorp.peski.mx --format json | jq -r '.sections.results[].ip_address_date'

# Solo los hallazgos críticos
python infoblox_audit.py audit --format json | jq '.findings[] | select(.severity=="CRIT")'

# Redes por encima de 90 %
python infoblox_audit.py ipam --format json | jq -r '.sections.networks[] | select(."util_%" >= 90) | .network'
```

### `--format csv -o`

Escribe un CSV por tabla en la carpeta indicada. El nombre de cada archivo lleva el comando
como prefijo. Los CSV van en UTF-8 con BOM, así que Excel abre bien los acentos.

```
$ python infoblox_audit.py dhcp --format csv -o /tmp/g/dhcp_csv
CSV guardados en /tmp/g/dhcp_csv/

dhcp_dhcp_members.csv  dhcp_dhcp_networks.csv  dhcp_failover.csv
dhcp_fixed_by_network.csv  dhcp_ranges.csv  dhcp_shared_networks.csv
```

```
rango,network,network_view,name,servidor,util_%,disable,comment
10.20.30.100 - 10.20.30.200,10.20.30.0/24,default,,FAILOVER: fo-cdmx,97.0,,
10.20.31.10 - 10.20.31.50,10.20.31.0/24,default,,NONE,,,
```

### `--filter` y los demás filtros

`--filter` existe en `ipam` (regex sobre todas las columnas) y en `dns` (regex sobre el nombre
de zona). Se aplica **después** de los demás filtros, así que todos suman:

```bash
# Redes de CDMX al 80 % o más, solo en el network view default, a Excel
python infoblox_audit.py ipam --network-view default --filter CDMX --min-util 80 --format csv -o cdmx

# Zonas inversas de la vista interna, con conteo de registros
python infoblox_audit.py dns --view interna --filter 'in-addr\.arpa$' --count-records
```

### Resumen de qué filtro aplica a qué

| Filtro | info | structure | ipam | dhcp | dns | search | audit | report |
|---|---|---|---|---|---|---|---|---|
| `--view` | | DNS | | | sí | DNS | DNS | DNS |
| `--network-view` | | IPAM | sí | sí | | IPAM/DHCP | IPAM/DHCP | IPAM/DHCP |
| `--filter` | | | sí | | zonas | | | |
| `--min-util` | | | sí | rangos | | | | |
| `--limit` | sí | sí | sí | sí | sí | 1000 fijo | sí | sí |

---

## 12. Recetas rápidas

| Quiero… | Comando |
|---|---|
| Ver si conecto y qué versión tengo | `info` |
| Un mapa del Grid para una presentación | `structure --depth 2 --no-ranges` |
| Saber qué redes se están llenando | `ipam --min-util 80 --no-containers` |
| Saber qué rangos DHCP están por agotarse | `dhcp --min-util 85` |
| Saber quién tiene una IP | `search 10.20.30.40` |
| Saber dónde está una MAC (switch, ticket) | `search 0050.569a.0102` |
| Encontrar todas las VMs VMware con reserva o lease | `search 00:50:56` |
| Ver todo lo de un nombre, incluso fuera de DNS | `search servidor.peski.mx --global` |
| Listar los registros de una zona | `dns --zone peski.mx --view default` |
| Una auditoría para entregar | `report --out auditoria_$(date +%F)` |
| Solo lo urgente | `audit --min-severity CRIT` |
| Comparar el Grid entre dos fechas | `report` en ambas fechas y comparar los `infoblox_audit.json` |

---

## 13. Problemas comunes

| Síntoma | Causa y solución |
|---|---|
| `Autenticación fallida (401)` | Usuario o contraseña incorrectos, o el usuario no tiene permiso de API en el Grid |
| `Error TLS` | El Grid usa un certificado de CA interna: `export INFOBLOX_CA_BUNDLE=/ruta/ca.pem`. En laboratorio, `--insecure` |
| `N consulta(s) con error (usa -v para verlas)` | Alguna consulta falló (permisos sobre ese objeto, o un filtro que tu versión no admite). El resto de resultados es válido; `-v` muestra cuál falló |
| Columna vacía (NIOS, DHCP_UTIL_%) | Tu versión WAPI no tiene ese campo o tu usuario no puede leerlo; `-v` lo indica |
| Muy lento | Usa `--network-view` / `--view`, `--limit`, evita `--count-records`, `--leases` y `--deep`, o sube `--timeout` |
| `search` de texto no encuentra nada | El Global Search de WAPI busca coincidencias de texto; prueba `--regex` con un patrón más amplio (`'peski'`) |
