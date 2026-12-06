# infoblox_audit

[![CI](https://github.com/jpesqueda/infoblox_audit/actions/workflows/ci.yml/badge.svg)](https://github.com/jpesqueda/infoblox_audit/actions/workflows/ci.yml)

Herramienta de consola para **auditar Infoblox NIOS vía WAPI, en solo lectura**:
ver la estructura del Grid, buscar información en IPAM, DHCP y DNS, y obtener
hallazgos de auditoría y un reporte HTML/JSON/CSV. Solo hace peticiones `GET`.

Incluye la búsqueda global de `infoblox-search/ib_search.py` como comando `search`
y usa la misma configuración (variables `INFOBLOX_*` o `~/.infoblox.ini`).

Guía completa de cada comando y opción, con ejemplos: [GUIA.md](GUIA.md).

## Instalación

Desde PyPI (instala el comando `infoblox_audit`):

```bash
pip install infoblox-audit        # o: pipx install infoblox-audit
infoblox_audit --version
```

Desde el código, sin instalar (los ejemplos de abajo usan esta forma; con pip
cambia `python infoblox_audit.py` por `infoblox_audit`):

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python infoblox_audit.py --version
```

## Configuración

```bash
export INFOBLOX_HOST=gm.tuempresa.local
export INFOBLOX_USER=auditor_ro
export INFOBLOX_CA_BUNDLE=/ruta/ca.pem     # opcional, si el Grid usa CA interna
# INFOBLOX_WAPI_VERSION=auto               # opcional (def. auto = la más alta del Grid)
# INFOBLOX_PASSWORD es opcional; si no está, se pide sin mostrarla
```

O copia `infoblox.ini.example` a `~/.infoblox.ini` (`chmod 600`). Usa un usuario de
**solo lectura** con acceso a la API. Si al usuario le faltan permisos sobre algún
objeto, esa consulta se reporta como error y el resto sigue.

## Comandos

| Comando | Qué muestra |
|---|---|
| `info` | Versión WAPI elegida, nombre del Grid, miembros: IP, rol (GM/candidato), plataforma, HW, HA, versión NIOS, DNS/DHCP on/off, estado del nodo y servicios con fallo |
| `structure` | Árbol completo: miembros → network views → contenedores → redes → rangos (con % de uso y servidor DHCP) y vistas DNS → zonas por tipo |
| `ipam` | Contenedores y redes v4/v6 con utilización, miembros DHCP, comentario y atributos extensibles; network views |
| `dhcp` | Miembros DHCP, rangos (servidor/failover, % uso), failover, shared networks, redes con DHCP, fixed addresses por red; `--fixed` y `--leases` opcionales |
| `dns` | Vistas, zonas authoritative/forward/delegated/stub con primarios/secundarios/NS group, NS groups; `--zone X` lista registros; `--count-records` |
| `search` | Por FQDN, IP, **MAC** o texto: registros DNS, estado IPAM, fixed, leases, red; `--global` usa el Global Search de WAPI |
| `audit` | Hallazgos con severidad CRIT/WARN/INFO (ver abajo) |
| `report` | Todo junto en una carpeta: `reporte.html`, `infoblox_audit.json`, `estructura.txt` y un CSV por tabla |

```bash
python infoblox_audit.py info
python infoblox_audit.py structure                       # árbol completo
python infoblox_audit.py structure --network-view default --depth 2 --no-ranges
python infoblox_audit.py ipam --min-util 80              # redes con >= 80 %
python infoblox_audit.py ipam --filter 'Site=CDMX'       # regex sobre cualquier columna
python infoblox_audit.py dhcp --leases
python infoblox_audit.py dns --filter 'peski' --zone peski.mx --view default
python infoblox_audit.py search peskicorp.peski.mx --global
python infoblox_audit.py search 10.20.30.40 --details
python infoblox_audit.py search 00:50:56:aa:bb:cc          # MAC (también 00-50-56-AA-BB-CC, 0050.56aa.bbcc)
python infoblox_audit.py search 00:50:56                   # OUI / MAC parcial
python infoblox_audit.py audit --warn 75 --crit 90 --min-severity WARN
python infoblox_audit.py audit --deep                    # + conflictos IP red por red (lento)
python infoblox_audit.py report --out ./reporte_infoblox
```

Salida en cualquier comando: `--format table` (def.), `--format json -o archivo.json`
(o `-o -` a stdout) y `--format csv -o carpeta`. Filtros comunes: `--view`,
`--network-view`, `--limit` (máx. objetos por tipo, def. 100000).

## Vista de resultados de `search`

Por defecto `search` muestra las mismas columnas que el Global Search del Grid Manager:

| Columna | Qué es |
|---|---|
| Name | Nombre del objeto (FQDN, red, hostname del lease…) |
| Type | Tipo como lo nombra el GUI: A Record, Host Record, Fixed Address, DHCP Lease, IPv4 Network… |
| Matched property | Campo del objeto que coincidió con tu búsqueda (Name, IPv4 Address, MAC Address, Comment, Extensible Attribute (Site)…) |
| Matched Value | Valor de ese campo |
| IP Address / Date | IP del objeto y, si tiene, la fecha (p. ej. fin del lease) en hora local |
| Comment | Comentario del objeto |
| View | Vista DNS o network view |

La coincidencia se calcula del lado del cliente comparando la búsqueda con los campos
que devuelve WAPI (exacta primero, luego parcial; con `--regex` usa la expresión).
Los objetos que aparecen por seguir una IP y no contienen el texto buscado se marcan
como `Contiene la IP` (la red) o `Relacionado`. El CSV usa los mismos encabezados y el
JSON añade `type`, `matched_property`, `matched_value`, `ip_address_date` y `comment` a
cada resultado. `--layout classic` vuelve a la tabla anterior
(categoría/tipo/nombre/valor/vista).

## Búsqueda por MAC

`search` reconoce la MAC en cualquier formato habitual: `aa:bb:cc:dd:ee:ff`,
`AA-BB-CC-DD-EE-FF`, Cisco `aabb.ccdd.eeff`, `aabbccddeeff` o con ceros omitidos
(`a:b:c:d:e:f`). La normaliza a `aa:bb:cc:dd:ee:ff` y consulta:

| Objeto WAPI | Filtro | Qué encuentra |
|---|---|---|
| `fixedaddress` | `mac=` | Reservas DHCP con esa MAC |
| `lease` | `hardware=` | Leases actuales e históricos de esa MAC |
| `ipv4address` | `mac_address=` | Vista IPAM (estado, nombres, conflictos) |
| `record:host` | `mac=` | Host records con esa MAC en alguna IP (configure_for_dhcp) |
| `macfilteraddress` | `mac=` | Filtros MAC donde está registrada |

Después sigue cada IP encontrada (registros A/PTR, red, etc.), igual que una búsqueda
por IP; `--no-follow` lo desactiva. Con una MAC parcial de 3 a 5 octetos (p. ej. el
OUI `00:50:56` de VMware) busca por regex en fixed addresses, leases y filtros MAC.
Si tu versión WAPI no admite alguno de esos filtros, esa consulta se salta y se
reporta con `-v`. Solo cubre IPv4 (en DHCPv6 se usa DUID, no MAC).

## Chequeos de `audit`

- **Miembros**: nodo `FAILED/OFFLINE` (CRIT) o `WARNING`; servicios (DNS, DHCP, NTP…) en `FAILED/WARNING`.
- **IPAM**: redes ≥ `--crit` (CRIT) / ≥ `--warn` (WARN); contenedores casi llenos; redes al 0 % (posibles huérfanas); redes deshabilitadas; redes sin comentario ni atributos extensibles.
- **DHCP**: rangos ≥ umbrales; rangos sin servidor (ni miembro ni failover); rangos que apuntan a un failover inexistente; rangos deshabilitados; redes con miembro DHCP pero sin rangos; MAC repetida en varias fixed addresses.
- **DNS**: zonas autoritativas sin primario ni NS group; zonas con un solo servidor; zonas deshabilitadas o bloqueadas; forward zones sin forwarders; vistas DNS sin zonas.
- **`--deep`**: IPs en conflicto (`ipv4address is_conflict=true`) en las primeras `--deep-max` redes.

## Compatibilidad entre versiones WAPI

Pensado para funcionar sin conocer de antemano la versión del Grid:

- `auto` consulta `/wapi/vX/?_schema` y usa la versión más alta soportada; si pides una que
  el Grid no tiene, baja a la más cercana inferior y avisa.
- Antes de pedir campos extra lee el `_schema` de cada objeto y **omite los campos que tu
  versión no tiene** (se listan en el JSON bajo `meta.campos_no_soportados`).
- Si un objeto no existe en tu versión (p. ej. `zone_stub`) se salta.
- Pagina resultados grandes (`_paging`); si un objeto no admite paginación, reintenta sin ella.
- Un error en una consulta no detiene la herramienta: se cuenta y se muestra con `-v`.

## Notas

- La utilización (`utilization`, `dhcp_utilization`) llega de WAPI en décimas de porcentaje
  (425 = 42.5 %); la herramienta ya la muestra en %.
- El rol "Grid Master" se deduce del `upgrade_group` del miembro, y la versión NIOS de
  `upgradestatus`; si tu usuario no tiene acceso a ese objeto, la columna sale vacía.
- `--insecure` desactiva la verificación TLS; úsalo solo en laboratorio.
- Probado contra un WAPI simulado (no contra un Grid real): si algún campo o filtro
  no se comporta igual en tu versión, corre con `-v` y comparte el aviso.

## Publicar una versión en PyPI

La publicación es automática con [Trusted Publishing](https://docs.pypi.org/trusted-publishers/)
(sin tokens): el workflow `.github/workflows/publish.yml` construye el paquete y lo sube
a PyPI cada vez que se publica un *release* en GitHub.

Configuración inicial (una sola vez):

1. En PyPI: *Your projects → Publishing → Add a new pending publisher → GitHub* con
   proyecto `infoblox-audit`, owner `jpesqueda`, repositorio `infoblox_audit`,
   workflow `publish.yml` y environment `pypi`.
2. En GitHub: *Settings → Environments → New environment* llamado `pypi`
   (opcional: exigir aprobación manual antes de publicar).

Para cada versión:

1. Sube `__version__` en `infoblox_audit.py` (p. ej. `1.0.1`) y haz push a `main`.
2. Crea un release con el tag `v1.0.1` (o `1.0.1`): *Releases → Draft a new release → Publish*.
   El workflow falla si el tag no coincide con `__version__`.
3. Revisa la pestaña *Actions*; al terminar, la versión aparece en
   <https://pypi.org/project/infoblox-audit/>.

## Licencia

[MIT](LICENSE) © 2026 jpesqueda
