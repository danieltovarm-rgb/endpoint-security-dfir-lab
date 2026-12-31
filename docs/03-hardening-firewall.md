# Auditoría y validación de Windows Firewall en FIN-PC01

**30 de diciembre de 2026 · Windows 11 Enterprise Evaluation · Equipo independiente**

El firewall estaba activo en los tres perfiles, pero ninguno registraba los paquetes descartados. Configuré por directiva local el estado del firewall y el registro de descartes en los perfiles privado y público. En la prueba funcional, Windows registró **cuatro descartes ICMP para cuatro solicitudes enviadas desde Kali**.

| Evaluación | Antes | Después | Variación |
|---|---:|---:|---:|
| Configuración efectiva del laboratorio | 3/6 (50 %) | 5/6 (83,33 %) | +33,33 puntos porcentuales |
| Recomendaciones CIS seleccionadas | 0/4 (0 %) | 4/4 (100 %) | +100 puntos porcentuales |

Ambas evaluaciones terminaron sin errores. Los porcentajes miden aspectos distintos y comparten configuraciones. El 100 % corresponde exclusivamente a las cuatro recomendaciones seleccionadas.

## 1. Alcance y criterios de aceptación

| Pregunta | Evidencia requerida |
|---|---|
| ¿Qué configuración aplica Windows? | `Enabled` y `LogBlocked` en `True` para Public y Private en `ActiveStore`. Se conserva Domain como comprobación complementaria. |
| ¿Quedaron definidos los valores de política? | Cuatro valores `REG_DWORD` iguales a `1` en las rutas evaluadas. |
| ¿Se puede investigar un descarte real? | Cuatro entradas `DROP ICMP` en el perfil público que coincidan con el origen, destino y momento de la prueba. |

## 2. Línea base y método

Ejecuté la auditoría con PowerShell en FIN-PC01. Estas consultas permiten contrastar el estado efectivo con la existencia de la rama de directivas.

```powershell
Get-NetFirewallProfile -PolicyStore ActiveStore |
Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction, LogAllowed, LogBlocked

Test-Path "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall"
```

Los tres perfiles mostraban `Enabled=True`, `DefaultInboundAction=Block`, `DefaultOutboundAction=Allow` y `LogBlocked=False`. La rama consultada no existía y las directivas revisadas figuraban como `Not Configured`. Esto explica por qué el firewall podía estar activo y, al mismo tiempo, fallar las comprobaciones de política explícita.

En `Invoke-EndpointSecurityAudit.ps1` implementé dos funciones de lectura.

- `Test-FirewallControl` consulta `ActiveStore` y compara cada propiedad con el valor esperado. Registra `ERROR` si la consulta falla o el resultado no se puede interpretar como verdadero o falso.
- `Test-RegistryControl` comprueba la clave, el nombre, el tipo y el dato. Una clave o valor ausente produce `FAIL`. Una excepción de lectura produce `ERROR`.

Cada módulo calcula `PASS / (PASS + FAIL) × 100` e informa los errores por separado. Si no hay controles evaluables, muestra `N/A`. El script exporta automáticamente los resultados operativos a `C:\SecurityLab\Reports` y presenta la evaluación CIS en consola.

<details>
<summary>Evidencias de la línea base · 07 a 09</summary>

![Auditoría de los seis controles operativos](../screenshots/07-auditoria-inicial-powershell.png)

![Estado inicial de la directiva local](../screenshots/08-gpo-firewall-baseline.png)

![Cuatro comprobaciones de registro fallidas](../screenshots/09-cis-firewall-baseline.png)

</details>

## 3. Remediación por directiva local

En `gpedit.msc` abrí **Computer Configuration → Windows Settings → Security Settings → Windows Defender Firewall with Advanced Security**. En las propiedades del firewall configuré **Firewall state → On** y **Logging → Customize → Log dropped packets → Yes** para Private y Public. Actualicé la política del equipo.

```powershell
gpupdate /target:computer /force
```

La siguiente tabla documenta los valores bajo `HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall`. La asociación con ISO/IEC 27001:2022 es una referencia de trazabilidad del laboratorio.

| CIS | Subclave | Valor | Antes → después | Riesgo | Anexo A |
|---|---|---|---|---|---|
| 9.2.1 | `PrivateProfile` | `EnableFirewall` | Ausente → 1 | RSK-006 | A.8.20 |
| 9.2.6 | `PrivateProfile\Logging` | `LogDroppedPackets` | Ausente → 1 | RSK-004 | A.8.15 |
| 9.3.1 | `PublicProfile` | `EnableFirewall` | Ausente → 1 | RSK-006 | A.8.20 |
| 9.3.6 | `PublicProfile\Logging` | `LogDroppedPackets` | Ausente → 1 | RSK-004 | A.8.15 |

Referencia técnica utilizada — *CIS Microsoft Windows 11 Stand-alone Benchmark v5.0.1*, nivel 1, páginas 350, 360, 365 y 375.

![Configuración de la directiva local](../screenshots/10-gpo-firewall-remediation.png)

## 4. Verificación posterior

A las 18:36:19 repetí la auditoría en FIN-PC01. Para reproducir la evaluación con la versión final guardada en la VM, ejecutar en PowerShell con permisos administrativos.

```powershell
& 'C:\SecurityLab\Scripts\Invoke-EndpointSecurityAudit.ps1'
```

| Control | Perfil | Propiedad | Antes | Después |
|---|---|---|---|---|
| LAB-001 | Public | Enabled | PASS | PASS |
| LAB-002 | Private | Enabled | PASS | PASS |
| LAB-003 | Domain | Enabled | PASS | PASS |
| LAB-004 | Public | LogBlocked | FAIL | PASS |
| LAB-005 | Private | LogBlocked | FAIL | PASS |
| LAB-006 | Domain | LogBlocked | FAIL | FAIL |

El reporte operativo posterior fue `FIN-PC01_Firewall_20261230_183619.csv`. La diferencia entre las dos evaluaciones se debe al alcance. El módulo operativo incluye Domain, mientras que las cuatro recomendaciones seleccionadas cubren Private y Public.

<details>
<summary>Evidencias posteriores · 11 y 12</summary>

![Cinco controles operativos aprobados y uno pendiente](../screenshots/11-firewall-operational-after.png)

![Cuatro recomendaciones CIS verificadas](../screenshots/12-cis-firewall-after.png)

</details>

## 5. Prueba funcional en red interna

Utilicé la red interna `SOC-DFIR-LAB` de VirtualBox con los adaptadores NAT y host-only desconectados. Kali usó `eth2` con `192.168.77.10/24` y FIN-PC01 usó `Ethernet 2` con `192.168.77.20/24` y perfil Public.

![Interfaces de la red interna del laboratorio](../screenshots/13-network-isolated-lab.png)

Desde Kali envié cuatro solicitudes de eco y consulté la tabla de vecinos.

```bash
ping -c 4 192.168.77.20
ip neigh show dev eth2
```

Kali transmitió cuatro paquetes y recibió cero respuestas. La entrada `STALE` asociaba el destino con `08:00:27:c0:f4:66`, la MAC de Ethernet 2. La pérdida de paquetes por sí sola dejaba abierta la causa. Para identificarla, consulté en FIN-PC01 la ruta efectiva del registro público y filtré las últimas 50 líneas por acción y origen.

```powershell
$FirewallLog = [Environment]::ExpandEnvironmentVariables(
    (Get-NetFirewallProfile -Name Public -PolicyStore ActiveStore).LogFileName
)

Get-Content -Path $FirewallLog -Tail 50 |
Select-String -Pattern 'DROP.*192\.168\.77\.10'
```

| Fecha y hora local | Acción | Origen → destino | Tipo / código | Dirección |
|---|---|---|---|---|
| 2026-12-30 19:03:18 | DROP ICMP | 192.168.77.10 → 192.168.77.20 | 8 / 0 | RECEIVE |
| 2026-12-30 19:03:19 | DROP ICMP | 192.168.77.10 → 192.168.77.20 | 8 / 0 | RECEIVE |
| 2026-12-30 19:03:20 | DROP ICMP | 192.168.77.10 → 192.168.77.20 | 8 / 0 | RECEIVE |
| 2026-12-30 19:03:21 | DROP ICMP | 192.168.77.10 → 192.168.77.20 | 8 / 0 | RECEIVE |

![Prueba conjunta de envío desde Kali y descartes registrados en FIN-PC01](../screenshots/14-firewall-functional-validation.png)

## 6. Conclusión y alcance residual

**FND-005 · Mitigación verificada en el perfil público.** La política de entrada ya bloqueaba por defecto. El cambio permitió reconstruir los cuatro descartes mediante el registro local. No añadí una regla específica para bloquear ICMP.

En Private comprobé la política y el estado efectivo. La prueba de tráfico cubrió únicamente Public. En Domain, `LAB-006` sigue en `FAIL` y requiere revisión si el equipo se incorpora a un dominio.

El trabajo aporta evidencia para la gestión de configuraciones y la generación de registros de NIST CSF 2.0 (PR.PS-01 y PR.PS-04). El alcance se limita a este equipo, las configuraciones indicadas y la muestra observada.
