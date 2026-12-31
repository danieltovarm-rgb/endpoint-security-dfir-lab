# Auditoría de contraseñas y bloqueo de cuentas en FIN-PC01

**30 y 31 de diciembre de 2026 · Windows 11 Enterprise Evaluation · PowerShell 5.1**

Corregí ocho desviaciones en las políticas locales de autenticación. El equipo pasó de cumplir **3 de 11 recomendaciones a cumplir las 11**. Separé los cambios en dos etapas para comprobar qué controles mejoraban en cada una. Los tres controles que ya cumplían conservaron su estado.

La revisión de la cuenta administrativa reveló una limitación de la auditoría general. Windows tenía una vigencia máxima de 42 días, pero la contraseña de `admin-lab` estaba exenta de expiración. Por eso evalué la cuenta por separado.

![Comparación de los once controles en las tres evaluaciones](../screenshots/24-authentication-remediation-comparison.png)

## 1. Resultados y alcance

Evalué las secciones 1.1 y 1.2 del *CIS Microsoft Windows 11 Stand-alone Benchmark v5.0.1*, nivel 1, páginas 33–58. El porcentaje se limita a estas once recomendaciones en una estación independiente.

| Evaluación local | PASS | FAIL | ERROR | Pendientes | Cumplimiento | CSV |
|---|---:|---:|---:|---:|---:|---|
| 30 dic · 22:34 · Línea base | 3 | 8 | 0 | 0 | 27,27 % | [Inicial](../reports/FIN-PC01_Authentication_20261230_223424_190.csv) |
| 30 dic · 22:48 · Contraseñas | 8 | 3 | 0 | 0 | 72,73 % | [Intermedio](../reports/FIN-PC01_Authentication_20261230_224803_399.csv) |
| 30 dic · 22:51 · Bloqueo | 11 | 0 | 0 | 0 | 100 % | [Final](../reports/FIN-PC01_Authentication_20261230_225126_830.csv) |
| 31 dic · 10:51 · Regresión | 11 | 0 | 0 | 0 | 100 % | [Regresión](../reports/FIN-PC01_Authentication_20261231_105148_446.csv) |

La cobertura fue de 11/11 en las cuatro mediciones. Calculé el cumplimiento como `PASS / (PASS + FAIL) × 100` y la cobertura como `(PASS + FAIL) / total × 100`. La mejora desde la línea base fue de **72,73 puntos porcentuales**.

## 2. Línea base de identidades y políticas

Encontré cinco cuentas locales. Solo `admin-lab` estaba habilitada. Tanto esta cuenta como la cuenta integrada `Administrator`, deshabilitada, pertenecían al grupo local de administradores.

Consulté las cuentas y exporté la política antes de aplicar cambios. Conservé el archivo INF en la VM y publiqué los resultados seleccionados en CSV.

~~~powershell
Get-LocalUser |
Select-Object Name, Enabled, PasswordRequired, PasswordLastSet, PasswordExpires, LastLogon

Get-LocalGroupMember -Group "Administrators" |
Select-Object Name, ObjectClass, PrincipalSource, SID

net accounts

$SecurityPolicyPath = "C:\SecurityLab\Reports\SecurityPolicy-Before.inf"
secedit /export /cfg $SecurityPolicyPath /areas SECURITYPOLICY

Get-Content $SecurityPolicyPath |
Select-String -Pattern '^(MinimumPasswordAge|MaximumPasswordAge|MinimumPasswordLength|PasswordComplexity|PasswordHistorySize|ClearTextPassword|LockoutBadCount|ResetLockoutCount|LockoutDuration|AllowAdministratorLockout)\s*='
~~~

Para 1.1.6 consulté el registro directamente.

~~~powershell
$RegistryPath = "HKLM:\SYSTEM\CurrentControlSet\Control\SAM"
Get-ItemProperty -Path $RegistryPath -Name RelaxMinimumPasswordLengthLimits -ErrorAction Stop |
Select-Object RelaxMinimumPasswordLengthLimits
~~~

La clave era accesible, pero el valor requerido estaba ausente. Clasifiqué el resultado como `FAIL`. Una excepción que impidiera leer la clave habría dejado el resultado en `ERROR`.

<details>
<summary>Evidencias 15–18 · Identidades y configuración inicial</summary>

![Cuentas locales y miembros de Administrators](../screenshots/15-iam-accounts-baseline.png)

![Política inicial de contraseñas y bloqueo](../screenshots/16-password-policy-baseline.png)

![Verificación manual de la directiva de bloqueo](../screenshots/17-account-lockout-policy-baseline.png)

![Política general y atributos iniciales de admin-lab](../screenshots/18-privileged-account-exception.png)

</details>

## 3. Validación del auditor

Ejecuté [Test-AuthenticationPolicy.ps1](../scripts/Test-AuthenticationPolicy.ps1) en PowerShell de 64 bits con privilegios administrativos. Cada ejecución genera una exportación nueva. Para reproducir la línea base es necesario partir de la configuración anterior al endurecimiento.

~~~powershell
& "C:\SecurityLab\Scripts\Test-AuthenticationPolicy.ps1"
~~~

La primera ejecución devolvió 2 PASS, 8 FAIL y 1 PENDING. El control manual 1.2.3 quedó pendiente. En `secpol.msc`, bajo **Account Policies → Account Lockout Policy**, comprobé que **Allow Administrator account lockout** figuraba como **Enabled**. Esta directiva se refiere a la cuenta integrada Administrator.

Solo después de verificar ese valor ejecuté la segunda variante.

~~~powershell
& "C:\SecurityLab\Scripts\Test-AuthenticationPolicy.ps1" -Manual123 Enabled
~~~

El resultado pasó del 20 % al 27,27 % porque completé la revisión manual. En ese intervalo no cambié ninguna política. También comprobé que el CSV inicial contenía 11 identificadores distintos, sin duplicados ni estados vacíos.

![Línea base con los once controles evaluados](../screenshots/19-cis-authentication-baseline.png)

## 4. Cambios aplicados y verificación

En `gpedit.msc` abrí **Computer Configuration → Windows Settings → Security Settings → Account Policies**. En **Password Policy** habilité primero la opción que permite superar el límite histórico de 14 caracteres. Elegí 15 como mínimo interno. En **Account Lockout Policy** ajusté primero la duración, después el intervalo de restablecimiento y finalmente el umbral.

| CIS | Directiva | Criterio | Inicial | Tras contraseñas | Tras bloqueo |
|---|---|---|---:|---:|---:|
| 1.1.1 | Historial | ≥ 24 | 0 | 24 | 24 |
| 1.1.2 | Vigencia máxima en días | 1–365 | 42 | 42 | 42 |
| 1.1.3 | Antigüedad mínima en días | ≥ 1 | 0 | 1 | 1 |
| 1.1.4 | Longitud mínima | ≥ 14 | 0 | 15 | 15 |
| 1.1.5 | Complejidad | Habilitada | 0 | 1 | 1 |
| 1.1.6 | Permitir mínimos superiores a 14 | DWORD 1 | Ausente | 1 | 1 |
| 1.1.7 | Cifrado reversible | Deshabilitado | 0 | 0 | 0 |
| 1.2.1 | Bloqueo en minutos | ≥ 15 | 10 | 10 | 15 |
| 1.2.2 | Umbral de fallos | 1–5 | 10 | 10 | 5 |
| 1.2.3 | Bloqueo de Administrator | Habilitado | Sí | Sí | Sí |
| 1.2.4 | Reinicio del contador en minutos | ≥ 15 | 10 | 10 | 15 |

Después de cada etapa apliqué la directiva y repetí la auditoría. Tras ajustar el bloqueo también contrasté los valores con `net accounts`.

~~~powershell
gpupdate /target:computer /force
& "C:\SecurityLab\Scripts\Test-AuthenticationPolicy.ps1" -Manual123 Enabled
~~~

<details>
<summary>Evidencias 20–23 · Directivas y auditorías posteriores</summary>

![Cambios en la política de contraseñas](../screenshots/20-password-policy-remediation.png)

![Resultado intermedio de ocho controles conformes](../screenshots/21-cis-password-policy-after.png)

![Cambios en la política de bloqueo](../screenshots/22-account-lockout-remediation.png)

![Once recomendaciones conformes](../screenshots/23-cis-authentication-after.png)

</details>

## 5. Comparación de los reportes

El [comparador](../scripts/Compare-AuthenticationPolicy.ps1) relaciona filas por `ControlID`. Comprueba el equipo, los identificadores, los campos obligatorios y la consistencia de los criterios. La versión publicada usa los nombres de los tres reportes del 30 de diciembre. Para repetir la comparación en otra carpeta, hay que conservar esos nombres e indicar la ruta con `-Directory`.

~~~powershell
& "C:\SecurityLab\Scripts\Compare-AuthenticationPolicy.ps1" -SelfTest
& "C:\SecurityLab\Scripts\Compare-AuthenticationPolicy.ps1"
~~~

| Comparación | Corregidos | Mantuvieron PASS | Mantuvieron FAIL | Regresiones | Revisión |
|---|---:|---:|---:|---:|---:|
| Inicial → Contraseñas | 5 | 3 | 3 | 0 | 0 |
| Contraseñas → Bloqueo | 3 | 8 | 0 | 0 | 0 |
| Inicial → Bloqueo | 8 | 3 | 0 | 0 | 0 |

[Consultar el CSV comparativo](../reports/FIN-PC01_AuthComparison_20261230_230443_019.csv). La clasificación indica cambios de estado. Si dos valores diferentes cumplen el mismo criterio, el comparador puede indicar `StablePASS`. Para revisar cambios dentro del rango admitido hay que contrastar las columnas de valores.

## 6. Excepción de la cuenta administrativa

Antes de intervenir, `net user admin-lab` mostró que la contraseña no era obligatoria y nunca expiraba. La marca `PasswordRequired=False` no permite deducir si la contraseña estaba vacía. Conservé la instantánea `S03-Authentication-Policies-Hardened` como punto de recuperación.

El procedimiento previsto para la cuenta local incluye cambiar la contraseña desde la sesión del usuario y aplicar ambos atributos desde PowerShell elevado.

~~~powershell
net user admin-lab /passwordreq:yes
Set-LocalUser -Name "admin-lab" -PasswordNeverExpires $false
~~~

La verificación individual queda documentada en la captura 25. Los criterios de aceptación son contraseña obligatoria, expiración habilitada con fecha calculada, fecha de cambio actualizada, cuenta habilitada y desbloqueada, y pertenencia a Administrators. La fecha de vencimiento de la cuenta puede permanecer vacía.

![Comprobación individual posterior de admin-lab](../screenshots/25-privileged-account-remediation.png)

La auditoría del 31 de diciembre mantuvo 11 PASS y cero errores. Esta medición independiente confirma que las políticas evaluadas conservaron su conformidad. Los atributos individuales se revisan por separado en las capturas 18 y 25.

## 7. Conclusión y límites

La principal diferencia observada fue que una política general conforme podía coexistir con una excepción en la única cuenta habilitada. Para evaluar el riesgo de acceso privilegiado hace falta revisar ambos niveles.

La evidencia cubre configuración y comparación de estados en FIN-PC01. Quedan fuera de esta medición la eficacia del bloqueo ante fallos reales, la aplicación de restricciones a otras cuentas y el cumplimiento integral del benchmark.
