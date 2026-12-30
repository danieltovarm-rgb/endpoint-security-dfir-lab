# FIN-PC01 · Línea base e investigación de eventos

[Inicio](../README.md) · [Alcance y metodología](01-alcance.md)

## Entorno

Desplegué Windows 11 Enterprise Evaluation x64 en VirtualBox sobre Windows 11 Pro. En la validación inicial registré la compilación 26300, 4 procesadores lógicos, 5,98 GB de RAM reconocidos, TPM presente y preparado y Secure Boot activo. Usé NAT durante las actualizaciones. La cuenta local admin-lab era la única habilitada entre los miembros de Administrators.

[01 · Configuración de la VM](../screenshots/01-fin-pc01-configuracion-vm.png) · [02 · Validación inicial](../screenshots/02-fin-pc01-validacion-sistema.png)

Las consultas siguientes se ejecutan en Windows PowerShell 5.1 como administrador dentro de la VM. Los recuentos cambian con el tiempo. Las horas corresponden al reloj local del invitado.

~~~powershell
Get-CimInstance Win32_OperatingSystem | Select-Object CSName, Caption, Version, BuildNumber, OSArchitecture
Get-CimInstance Win32_ComputerSystem | Select-Object Name, NumberOfLogicalProcessors, TotalPhysicalMemory
Get-Tpm | Select-Object TpmPresent, TpmReady
Confirm-SecureBootUEFI
~~~

## FND-001 · Firmas de Defender

Defender mostraba antivirus, protección en tiempo real y monitoreo de comportamiento activos. La fecha de las firmas era el 16 de septiembre de 2025. Para actualizar las definiciones y comprobar el resultado utilicé estas instrucciones. La primera modifica el estado de Defender.

~~~powershell
Update-MpSignature
Get-MpComputerStatus | Format-List AntivirusEnabled, RealTimeProtectionEnabled, BehaviorMonitorEnabled, AntivirusSignatureVersion, AntivirusSignatureLastUpdated, AntivirusSignatureAge, DefenderSignaturesOutOfDate
~~~

El 29 de diciembre de 2026 observé la versión 1.469.20.0, antigüedad de 0 días y DefenderSignaturesOutOfDate en False. Las tres protecciones seguían activas. Cerré el hallazgo de vigencia. La capacidad de detectar amenazas requiere pruebas adicionales.

[03 · Resultado de Defender](../screenshots/03-defender-actualizacion-firmas.png) · [04 · Windows Update](../screenshots/04-windows-update-verificacion.png)

Revisé Windows Update por separado. La lista de Get-HotFix complementa esa revisión y por sí sola no acredita la cobertura completa de parches.

<a id="investigacion"></a>
## Investigación del evento 4907

Durante el mantenimiento identifiqué una concentración de cambios en la lista de auditoría de objetos (SACL). Formulé dos preguntas y tomé muestras independientes.

| Selección | Resultado | Límite |
|---|---|---|
| Últimos 5 000 registros de Security | 4 910 eventos 4907, equivalentes al 98,2 % | Describe la composición de esa ventana. |
| Últimos 1 000 eventos filtrados por 4907 en una consulta posterior | TiWorker.exe y FIN-PC01$ en los 1 000. Hubo 998 registros de tipo File y 2 de tipo Key. | La atribución se limita a esos 1 000 registros. |

~~~powershell
Get-WinEvent -LogName Security -MaxEvents 5000 |
    Group-Object Id | Sort-Object Count -Descending |
    Select-Object -First 10 Name, Count

$events = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4907} -MaxEvents 1000
$events | ForEach-Object {
    $xml = [xml]$_.ToXml()
    $data = @{}
    foreach ($field in $xml.Event.EventData.Data) {
        $data[$field.Name] = $field.'#text'
    }
    [PSCustomObject]@{
        Process = $data['ProcessName']
        Account = $data['SubjectUserName']
        ObjectType = $data['ObjectType']
    }
} | Group-Object Process, Account, ObjectType |
    Sort-Object Count -Descending | Format-Table Count, Name -Wrap
~~~

Para revisar el caso individual, identifiqué el registro 30095 del 29 de diciembre a las 19:32:15. El SID S-1-5-18 corresponde a SYSTEM. El objeto era una clave de StateRepository en el Registro. La política Audit Policy Change permitía registrar la modificación de la SACL aunque la auditoría ordinaria de acceso al Registro estuviera desactivada.

La siguiente consulta recupera el registro por identificador mientras se conserve en Security. Comprueba la fecha antes de reutilizarlo en otra instalación.

~~~powershell
$evento = Get-WinEvent -LogName Security -FilterXPath '*[System[EventID=4907 and EventRecordID=30095]]' -ErrorAction Stop
$evento | Format-List TimeCreated, RecordId, Message
$xml = [xml]$evento.ToXml()
$ruta = ($xml.Event.EventData.Data | Where-Object Name -eq 'ProcessName').'#text'
Get-AuthenticodeSignature -FilePath $ruta | Format-List Status, Path, SignerCertificate
~~~

[05 · Firma del archivo consultado](../screenshots/05-tiworker-validacion-firma.png)

**Dictamen provisional.** La ruta de TiWorker.exe en WinSxS, la firma válida de Microsoft Windows, la identidad del sistema y el contexto temporal son compatibles con mantenimiento legítimo. Verifiqué el archivo disponible al consultar la ruta. Para atribuir el cambio a un paquete concreto habría que correlacionar la hora con los registros de mantenimiento. Evité excluir globalmente el evento 4907.

<a id="visibilidad"></a>
## Visibilidad antes del hardening

~~~powershell
Get-LocalUser | Select-Object Name, Enabled, PasswordRequired, PasswordLastSet
Get-LocalGroupMember -Group Administrators
net accounts
Get-NetFirewallProfile -PolicyStore ActiveStore |
    Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction, LogAllowed, LogBlocked
netsh advfirewall show currentprofile
auditpol /get /category:*
Get-WinEvent -ListLog Security,System,Application |
    Select-Object LogName, RecordCount, MaximumSizeInBytes, LogMode
~~~

| ID | Observación | Decisión |
|---|---|---|
| FND-002 | admin-lab tenía PasswordRequired en False. El campo no revela si la contraseña está vacía. | Revisar la exigencia individual. |
| FND-003 y 004 | Longitud mínima de 0 e historial desactivado. | Comparar la política con la referencia de endurecimiento. |
| FND-005 | Los tres perfiles estaban activos con bloqueo entrante y salida permitida por defecto. El perfil Public estaba en uso. LogAllowed y LogBlocked estaban desactivados. | Validar el registro de descartes con una prueba controlada. |
| FND-006 | Process Creation figuraba como No Auditing. | Repetir el mismo caso antes y después de ajustar la auditoría. |
| FND-007 | Security, System y Application admitían 20 MB cada uno con rotación circular. | Medir la retención en operación normal. La capacidad por sí sola no demuestra pérdida de evidencias. |

### Prueba de creación de procesos

El registro histórico 4688 con RecordId 1 motivó una comprobación de la política vigente. Ejecuté whoami.exe /user y consulté Security por hora, PID y ruta. El criterio para documentar ausencia de coincidencias exige ejecución exitosa, PID y horas válidos, consulta sin errores y cero coincidencias. Una consulta fallida queda fuera del cálculo.

[06 · Salida de la prueba de creación de procesos](../screenshots/06-baseline-process-creation.png)

Para repetir la comprobación, este bloque detiene la prueba ante un error de consulta distinto de la ausencia de eventos. El recuento corresponde únicamente a la ventana indicada.

~~~powershell
$inicio = Get-Date

$proceso = Start-Process `
    -FilePath "$env:SystemRoot\System32\whoami.exe" `
    -ArgumentList "/user" `
    -PassThru -Wait

Start-Sleep -Seconds 5

$fin = Get-Date

$eventos = Get-WinEvent -FilterHashtable @{
    LogName   = 'Security'
    Id        = 4688
    StartTime = $inicio
    EndTime   = $fin
} -ErrorAction SilentlyContinue -ErrorVariable errores

$coincidencias = @(
    foreach ($evento in $eventos) {
        $xml = [xml]$evento.ToXml()
        $datos = @{}

        foreach ($campo in $xml.Event.EventData.Data) {
            $datos[$campo.Name] = $campo.'#text'
        }

        if (
            $datos['NewProcessName'] -like '*\whoami.exe' -and
            [Convert]::ToInt64(
                ($datos['NewProcessId'] -replace '^0x',''), 16
            ) -eq $proceso.Id
        ) {
            $evento
        }
    }
)

$fallosConsulta = @(
    $errores | Where-Object {
        $_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*'
    }
)

[PSCustomObject]@{
    Hostname        = $env:COMPUTERNAME
    TestProcess     = 'whoami.exe'
    ProcessID       = $proceso.Id
    ExitCode        = $proceso.ExitCode
    StartTime       = $inicio
    EndTime         = $fin
    EventID         = 4688
    MatchingEvents  = $coincidencias.Count
    QueryErrors     = $fallosConsulta.Count
} | Format-List
~~~

## Cierre

Conservé una instantánea de la VM antes del endurecimiento. La línea base permite medir por separado la auditoría nativa y las fuentes que se incorporen después. La comparación deberá usar la misma acción y ventanas equivalentes.

Referencias de Microsoft · [4907](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4907) · [4688](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688) · [Estado de Defender](https://learn.microsoft.com/en-us/powershell/module/defender/get-mpcomputerstatus)
