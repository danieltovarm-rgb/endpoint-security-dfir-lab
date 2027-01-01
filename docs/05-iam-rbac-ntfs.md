# Gestión de identidades y accesos en FIN-PC01

**Andes Financial Services · Caso ficticio · Windows 11 Enterprise Evaluation · 31 de diciembre de 2026**

En una estación financiera, las cuatro cuentas tenían el rol previsto, pero la carpeta de nóminas heredaba permisos de modificación para usuarios autenticados. Corregí la herencia, asigné permisos por función y ejecuté pruebas con las identidades de los cuatro empleados. Después comprobé el cambio de puesto de EMP-001 y retiré el acceso departamental de EMP-002.

| Pregunta de control | Resultado | Evidencia |
|---|---|---|
| ¿Se cumplía la matriz inicial de accesos? | 64/64 operaciones coincidieron. Windows permitió 16 y denegó 48. | [Consolidado](../reports/FIN-PC01_NTFS_e6313b7a6510_20261231_185450_945.csv) |
| ¿El ascenso retiró la escritura anterior? | 8/8 aperturas según lo previsto. EMP-001 perdió escritura en Informes y la obtuvo en Aprobaciones. | [Prueba posterior](../reports/EMP-001_MoverAccess_20261231_211917_688.csv) |
| ¿La baja preservó la función de supervisión? | EMP-002 quedó deshabilitado y sin grupo financiero. EMP-001 permaneció como único supervisor. | [Antes y después](../reports/EMP-002_Leaver_20261231_212638_878.csv) |

![Resultados de las 64 operaciones por identidad](../screenshots/47-iam-functional-validation-summary.png)

## 1. Alcance y criterio de decisión

Trabajé con cuentas y grupos locales, cuatro carpetas NTFS y archivos ficticios. El ciclo de alta, cambio y baja corresponde a un escenario empresarial simulado. Los cambios de membresía, las ACL y las pruebas de archivos se ejecutaron en la VM. La [auditoría de autenticación](04-autenticacion.md) documenta por separado las políticas generales de contraseñas y bloqueo.

Distinguí tres niveles de evidencia. La membresía identifica el rol asignado. La lista de control de acceso discrecional (DACL) define las autorizaciones del recurso. La prueba funcional muestra qué operación pudo realizar cada usuario bajo su propio token.

### Matriz inicial aprobada para el ejercicio

| Cuenta inicial | Grupo local | Informes | Aprobaciones | Nominas | Auditoria |
|---|---|:---:|:---:|:---:|:---:|
| EMP-001 · fin-analista01 | GRP_FIN_ANALISTAS | M | RX | — | — |
| EMP-002 · fin-supervisor01 | GRP_FIN_SUPERVISORES | RX | M | — | — |
| EMP-003 · fin-auditor01 | GRP_FIN_AUDITORES | — | RX | — | RX |
| EMP-004 · fin-nominas01 | GRP_FIN_NOMINAS | — | — | M | — |

**M** permite modificar el contenido. **RX** concede lectura y ejecución. **—** indica ausencia de autorización funcional. Los cuatro grupos recibieron RX sobre la raíz exclusivamente, por lo que podían ver los nombres de las carpetas. SYSTEM y Administrators conservaron control total para mantenimiento.

## 2. Alta y reconciliación de roles

Creé los grupos y las cuentas deshabilitadas. Asigné una membresía financiera por empleado antes de habilitar las identidades. La segunda ejecución de los scripts de grupos y asignaciones reconoció los objetos existentes.

| Paso | Herramienta | Evidencia |
|---|---|---|
| Crear grupos y repetir la ejecución | [New-FinanceSecurityGroups.ps1](../scripts/New-FinanceSecurityGroups.ps1) | [26 · Creación](../screenshots/26-rbac-group-provisioning.png) · [27 · Idempotencia](../screenshots/27-rbac-group-idempotency.png) |
| Crear usuarios y revisar atributos | [New-FinanceUsers.ps1](../scripts/New-FinanceUsers.ps1) | [28 · Alta](../screenshots/28-iam-user-provisioning.png) · [29 · Comprobación inicial](../screenshots/29-iam-user-security-validation.png) |
| Asignar y consultar roles directos | [Set-FinanceRoleMembership.ps1](../scripts/Set-FinanceRoleMembership.ps1) | [30 · Asignaciones](../screenshots/30-rbac-role-assignment.png) · [31 · Membresías](../screenshots/31-rbac-membership-audit.png) |
| Comparar la matriz con el estado real | [Test-FinanceRoleAlignment.ps1](../scripts/Test-FinanceRoleAlignment.ps1) | [32 · Control negativo](../screenshots/32-iam-reconciliation-negative-test.png) · [33 · Reconciliación real](../screenshots/33-iam-access-reconciliation.png) |

El control negativo intercambió en memoria los roles de analista y supervisor. Aunque los recuentos seguían siendo cuatro usuarios y cuatro membresías, se detectaron dos asignaciones faltantes y dos no autorizadas. En la [revisión real](../reports/FIN-PC01_RoleAlignment_20261231_140954_387.csv) obtuve cuatro coincidencias, cero ausencias y cero asignaciones no autorizadas.

**Corrección antes de activar las cuentas.** Las cuatro identidades tenían fecha de establecimiento de contraseña, pero mostraban `PasswordRequired=False`. La validación detuvo el piloto. Apliqué el siguiente ajuste sin recrear las cuentas y comprobé que las cuatro exigían contraseña. La captura 29 corresponde al estado inicial y la 41 recoge la verificación posterior.

~~~powershell
$FinanceUsers = 'fin-analista01','fin-supervisor01','fin-auditor01','fin-nominas01'
foreach ($User in $FinanceUsers) {
    net user $User /passwordreq:yes
    if ($LASTEXITCODE -ne 0) { throw "Error updating $User" }
}
Get-LocalUser | Where-Object Name -in $FinanceUsers |
    Select-Object Name, Enabled, PasswordRequired, PasswordExpires
~~~

## 3. Protección de los recursos NTFS

### Hallazgo y diagnóstico

En `C:\AndesFinancial` y `Nominas`, `icacls` mostró lectura y ejecución para Users y dos entradas de modificación para Authenticated Users. Una se aplicaba al propio directorio y la otra se propagaba a los descendientes. Las cinco carpetas tenían cinco entradas heredadas cada una. En ese momento las cuentas financieras estaban deshabilitadas. La línea base demuestra exposición potencial, sin acreditar acceso previo a información salarial.

~~~powershell
icacls "C:\AndesFinancial"
icacls "C:\AndesFinancial\Nominas"
$ACL = Get-Acl -LiteralPath 'C:\AndesFinancial\Nominas'
$ACL.Access | Select-Object IdentityReference, FileSystemRights,
    AccessControlType, IsInherited, InheritanceFlags, PropagationFlags
~~~

[34 · Permisos de Nóminas](../screenshots/34-ntfs-permissions-baseline.png) · [35 · Herencia en cinco directorios](../screenshots/35-ntfs-inheritance-assessment.png)

### Remediación en dos fases

Guardé las DACL originales con `icacls /save` antes de modificar el árbol vacío. La versión de [Protect-FinanceRoot.ps1](../scripts/Protect-FinanceRoot.ps1) utilizada para aplicar el cambio construyó en memoria una DACL protegida con dos entradas explícitas heredables, SYSTEM y Administrators. Conservé la herencia en las cuatro subcarpetas.

[Set-FinanceFolderAccess.ps1](../scripts/Set-FinanceFolderAccess.ps1) añadió 14 entradas departamentales. Para M separé RX y escritura en el directorio de la modificación heredable sobre su contenido. Así evité conceder directamente el derecho de eliminar la propia carpeta departamental al rol. Las pruebas de eliminación se limitaron a archivos.

| Directorio | ACE iniciales | Tras proteger la raíz | Tras asignar roles |
|---|---:|---:|---:|
| AndesFinancial | 5 | 2 | 6 |
| Informes | 5 | 2 | 5 |
| Aprobaciones | 5 | 2 | 6 |
| Nominas | 5 | 2 | 4 |
| Auditoria | 5 | 2 | 3 |
| **Total** | **25** | **10** | **24** |

Las 15 entradas generales de Users y Authenticated Users se redujeron a cero. La segunda previsualización de permisos departamentales indicó cero reglas adicionales en cada carpeta.

[36 · Plan de la raíz](../screenshots/36-ntfs-hardening-precheck.png) · [37 · Protección aplicada](../screenshots/37-ntfs-root-hardening.png) · [38 · Plan departamental](../screenshots/38-ntfs-rbac-precheck.png) · [39 · Aplicación](../screenshots/39-ntfs-rbac-implementation.png) · [40 · Verificación independiente](../screenshots/40-ntfs-rbac-verification.png)

## 4. Validación funcional

Con [Initialize-FinancePilot.ps1](../scripts/Initialize-FinancePilot.ps1) preparé 48 archivos de prueba diferentes para lectura, modificación y eliminación. Las 16 operaciones de creación utilizaron rutas nuevas. Probé primero al analista y después habilité las otras tres cuentas.

[41 · Activación piloto](../screenshots/41-iam-pilot-activation.png) · [42 · Analista](../screenshots/42-ntfs-functional-test-analyst.png) · [43 · Activación restante](../screenshots/43-iam-department-accounts-enabled.png) · [44 · Supervisor](../screenshots/44-ntfs-functional-test-supervisor.png) · [45 · Auditor](../screenshots/45-ntfs-functional-test-auditor.png) · [46 · Nóminas](../screenshots/46-ntfs-functional-test-payroll.png)

Ejecuté [Test-FinanceAccess.ps1](../scripts/Test-FinanceAccess.ps1) desde procesos iniciados con cada identidad. [Merge-FinanceAccess.ps1](../scripts/Merge-FinanceAccess.ps1) comprobó el identificador de ejecución, el SID, la unicidad de las combinaciones y la correspondencia con la matriz. Un rechazo esperado cuenta como PASS. Un archivo inexistente u otro error técnico no acredita una denegación autorizada.

| Identidad y reporte original | Permitidas | Denegadas | PASS | Excesos | Faltantes | Errores |
|---|---:|---:|---:|---:|---:|---:|
| [fin-analista01](../reports/NTFS-e6313b7a6510-fin-analista01.csv) | 5 | 11 | 16 | 0 | 0 | 0 |
| [fin-supervisor01](../reports/NTFS-e6313b7a6510-fin-supervisor01.csv) | 5 | 11 | 16 | 0 | 0 | 0 |
| [fin-auditor01](../reports/NTFS-e6313b7a6510-fin-auditor01.csv) | 2 | 14 | 16 | 0 | 0 | 0 |
| [fin-nominas01](../reports/NTFS-e6313b7a6510-fin-nominas01.csv) | 4 | 12 | 16 | 0 | 0 | 0 |
| **Total** | **16** | **48** | **64** | **0** | **0** | **0** |

La lectura del auditor en Aprobaciones y Auditoria fue permitida. Las otras 14 operaciones se denegaron como estaba previsto. Las pruebas cubrieron lectura, creación, modificación y eliminación de archivos. No midieron ejecución de programas, cambios de propietario ni modificación de las DACL por el creador de un documento.

## 5. Cambio de puesto de EMP-001

Conservé la cuenta `fin-analista01` y su RID 1008 para mantener la trazabilidad. A partir del ascenso, el nombre de la cuenta ya no describe su rol. La combinación de Analistas y Supervisores se evaluó únicamente en memoria como conflicto de segregación de funciones.

Con [Move-FinanceRole.ps1](../scripts/Move-FinanceRole.ps1) retiré primero el grupo de analistas y luego asigné el de supervisores. El token de una sesión nueva contenía el RID 1005 y no contenía el 1004.

| Carpeta | Antes del ascenso | Apertura de lectura posterior | Apertura de escritura posterior |
|---|---|---|---|
| Informes | M | Permitida | Denegada |
| Aprobaciones | RX | Permitida | Permitida |
| Nominas | Sin autorización | Denegada | Denegada |
| Auditoria | Sin autorización | Denegada | Denegada |

Las ocho comprobaciones abrieron archivos existentes solicitando lectura o escritura, sin cambiar los datos. Constituyen una medición distinta de las 64 operaciones iniciales.

[48 · Simulación del conflicto](../screenshots/48-iam-mover-sod-precheck.png) · [49 · Cambio de membresía](../screenshots/49-iam-mover-role-change.png) · [50 · Nuevo token y permisos](../screenshots/50-iam-mover-effective-access.png) · [Registro del cambio](../reports/EMP-001_Mover_20261231_211830_052.csv)

## 6. Baja de EMP-002 y estado final

Con [Invoke-FinanceLeaver.ps1](../scripts/Invoke-FinanceLeaver.ps1) comprobé que los dos supervisores estaban habilitados antes de la baja. Deshabilité a EMP-002 y retiré su grupo financiero. El reporte posterior conserva su identidad y registra que EMP-001 permanece habilitado como único supervisor.

| Empleado | Cuenta | Rol inicial | Rol final | Estado final | Administrador directo |
|---|---|---|---|---|---|
| EMP-001 | fin-analista01 | Analistas | Supervisores | Habilitada | No |
| EMP-002 | fin-supervisor01 | Supervisores | Ninguno | Deshabilitada | No |
| EMP-003 | fin-auditor01 | Auditores | Auditores | Habilitada | No |
| EMP-004 | fin-nominas01 | Nóminas | Nóminas | Habilitada | No |

![Matriz anterior y posterior a la baja de EMP-002](../screenshots/51-iam-leaver-deprovisioning.png)

[52 · Comprobación independiente](../screenshots/52-iam-leaver-verification.png) · [Registro de baja](../reports/EMP-002_Leaver_20261231_212638_878.csv)

**Consideración operativa.** El grupo de analistas quedó vacío. La función de supervisión conserva un responsable, pero la elaboración de informes requiere asignar un reemplazo si el proceso debe continuar. La comprobación de baja cubrió habilitación y membresías directas. No acredita la invalidación de sesiones anteriores ni la revocación de accesos externos.

## 7. Cómo reproducir el ejercicio

Utilizar una VM de laboratorio aislada. Los scripts están adaptados a FIN-PC01, sus RID, sus rutas y su matriz. Para repetir el ciclo completo, partir de un estado anterior al alta, revisar las constantes de identidad y preparar cuatro carpetas vacías bajo `C:\AndesFinancial`. Conservar el respaldo de DACL y una instantánea. Los bloques siguientes resumen la secuencia del ejercicio y deben ejecutarse por fase y bajo la identidad indicada.

<details>
<summary>Secuencia de PowerShell y puntos de comprobación</summary>

**Alta y asignación · admin-lab elevado**. Verificar que las cuentas estén deshabilitadas y exijan contraseña antes de activarlas.

~~~powershell
Set-Location C:\SecurityLab\Scripts
.\New-FinanceSecurityGroups.ps1
.\New-FinanceUsers.ps1
.\Set-FinanceRoleMembership.ps1
.\Test-FinanceRoleAlignment.ps1 -SelfTest
.\Test-FinanceRoleAlignment.ps1
~~~

**Permisos · admin-lab elevado**. Crear una copia nueva sin sobrescribir la original. El script de protección de este laboratorio comprueba el tamaño del respaldo original de 1 360 bytes. Revisar esa condición al adaptar el ejercicio. Aplicar cada cambio solo tras revisar su previsualización.

~~~powershell
$BackupPath = "C:\SecurityLab\Reports\NTFS-Before.acl"
if (Test-Path -LiteralPath $BackupPath) { throw "Backup already exists" }
icacls "C:\AndesFinancial" /save "$BackupPath" /T
if ($LASTEXITCODE -ne 0) { throw "Backup failed" }
.\Protect-FinanceRoot.ps1
.\Protect-FinanceRoot.ps1 -Apply
.\Set-FinanceFolderAccess.ps1
.\Set-FinanceFolderAccess.ps1 -Apply
.\Set-FinanceFolderAccess.ps1
~~~

**Pruebas iniciales.** Ejecutar `Initialize-FinancePilot.ps1` una sola vez como administrador y conservar el RunId generado. Iniciar un proceso por empleado mediante `runas /profile`. Tras validar al analista, habilitar individualmente las otras tres cuentas previamente reconciliadas. Ejecutar las pruebas desde cada proceso estándar. Sustituir el identificador en una ejecución nueva y actualizar su referencia en el script de cambio de puesto.

~~~powershell
# Ejemplo desde la consola de admin-lab
runas /profile /user:FIN-PC01\fin-analista01 "powershell.exe -NoProfile"
# En la nueva consola del empleado
whoami
& "C:\SecurityLab\Scripts\Test-FinanceAccess.ps1" -RunId e6313b7a6510
~~~

**Consolidación y cambio · admin-lab elevado**. Cerrar los procesos anteriores del empleado antes del cambio.

~~~powershell
Set-Location C:\SecurityLab\Scripts
.\Merge-FinanceAccess.ps1 -RunId e6313b7a6510
.\Move-FinanceRole.ps1
.\Move-FinanceRole.ps1 -Apply
~~~

**Sesión nueva de EMP-001**. Verificar el token y los ocho accesos.

~~~powershell
& "C:\SecurityLab\Scripts\Move-FinanceRole.ps1" -Verify
~~~

**Baja · admin-lab elevado**. Cerrar las sesiones de EMP-002 antes de la baja. Revisar la simulación previa a la aplicación.

~~~powershell
Set-Location C:\SecurityLab\Scripts
.\Invoke-FinanceLeaver.ps1
.\Invoke-FinanceLeaver.ps1 -Apply
Get-LocalUser -Name 'fin-supervisor01' | Select-Object Name, Enabled, SID
Get-LocalGroupMember -Group 'GRP_FIN_SUPERVISORES'
~~~

</details>

## 8. Trazabilidad y conclusión

| Referencia de diseño | Evidencia del laboratorio |
|---|---|
| ISO/IEC 27001:2022 A.5.3 · Segregación de funciones | Simulación de roles incompatibles y retirada del rol anterior |
| A.5.16 y A.5.18 · Identidades y derechos de acceso | Alta, reconciliación, cambio y baja |
| A.8.3 · Restricción del acceso a la información | DACL departamentales y pruebas funcionales |
| NIST CSF 2.0 PR.AA-05 | Comparación entre autorizaciones previstas y accesos observados |

La reconciliación inicial verificó quién pertenecía a cada grupo. La revisión de las ACL descubrió una vía adicional de acceso por herencia. Reunir ambas evidencias y comprobar operaciones reales permitió validar la matriz en el alcance ensayado. Las referencias anteriores orientan el diseño del laboratorio y no acreditan una certificación.

