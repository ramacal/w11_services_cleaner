# Auto-elevar permisos si no se ejecuta como Administrador
if (-NOT ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Start-Process powershell.exe "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`"" -Verb RunAs
    exit
}

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

# =========================
# CONFIG Y SEGURIDAD WINDOWS 11
# =========================
$backupPath = "$PSScriptRoot\servicios_backup.json"

# METRICAS: NUNCA DESACTIVAR
$ServiciosCriticos = @(
    "RpcSs", "DcomLaunch", "PlugPlay", "EventLog", "CoreMessagingRegistrar",
    "ProfSvc", "Winmgmt", "Themes", "Dhcp", "Dnscache", "CryptSvc", "LanmanWorkstation",
    "BFE", "mpssvc", "WinDefend", "wscsvc", "SgrmBroker", "SystemEventsBroker",
    "TimeBrokerSvc", "LSM", "BrokerInfrastructure", "Power"
)

# METRICAS: SEGURO DESACTIVAR para GAMING
$ServiciosGaming = @(
    "DiagTrack", "dmwappushservice", "SysMain", "WSearch",
    "MapsBroker", "Fax", "RetailDemo", "OneSyncSvc", "CDPUserSvc", "WpnUserService"
)

# METRICAS: SEGURO DESACTIVAR para USO DIARIO / DEV
$ServiciosSeguros = @(
    "DiagTrack", "dmwappushservice", "MapsBroker", "Fax", "RetailDemo"
)

function CargarBackup() {
    if (Test-Path $backupPath) {
        $json = Get-Content $backupPath -Raw
        if ([string]::IsNullOrWhiteSpace($json)) { return [PSCustomObject]@{} }
        return $json | ConvertFrom-Json
    }
    return [PSCustomObject]@{}
}

function GuardarBackup($data) {
    if (-not $data) { $data = [PSCustomObject]@{} }
    $data | ConvertTo-Json -Depth 3 | Set-Content $backupPath -Force
}

function ObtenerRecomendacion($nombreServicio) {
    if ($nombreServicio -in $ServiciosCriticos) { return "[CRITICO] NO DESACTIVAR" }
    if ($nombreServicio -match "^DiagTrack$|^dmwappushservice$|^MapsBroker$|^RetailDemo$|^Fax$") {
        return "[SEGURO] Bloatware/Telemetria"
    }
    if ($nombreServicio -in $ServiciosGaming) { return "[SEGURO] Rendimiento Gaming" }
    if ($nombreServicio -match "Xbox|Xbl") { return "[OPCIONAL] Solo si no usas Xbox" }
    if ($nombreServicio -match "bthserv|^Bth") { return "[OPCIONAL] Solo si no usas Bluetooth" }
    if ($nombreServicio -match "Spooler") { return "[OPCIONAL] Solo si no usas Impresora" }
    if ($nombreServicio -match "vmms|vmic") { return "[OPCIONAL] Solo si no usas VMs/Docker" }
    return "[NEUTRAL] Evaluar con cuidado"
}

# =========================
# INTERFAZ (FORM)
# =========================
$form = New-Object System.Windows.Forms.Form
$form.Text = "Optimizador PRO de Servicios W11 - Análisis y Seguridad (Malware)"
$form.Size = New-Object System.Drawing.Size(1300, 700)
$form.StartPosition = "CenterScreen"
$form.BackColor = [System.Drawing.Color]::WhiteSmoke

# =========================
# DATAGRID
# =========================
$grid = New-Object System.Windows.Forms.DataGridView
$grid.Size = New-Object System.Drawing.Size(1260, 480)
$grid.Location = New-Object System.Drawing.Point(15, 15)
$grid.AllowUserToAddRows = $false
$grid.AllowUserToDeleteRows = $false
$grid.ReadOnly = $true
$grid.SelectionMode = "FullRowSelect"
$grid.MultiSelect = $false
$grid.AutoSizeColumnsMode = "Fill"
$grid.RowHeadersVisible = $false
$grid.BackgroundColor = [System.Drawing.Color]::White
$grid.ColumnCount = 9

$grid.Columns[0].Name = "Servicio"
$grid.Columns[1].Name = "Estado"
$grid.Columns[2].Name = "Inicio"
$grid.Columns[3].Name = "RAM (MB)"
$grid.Columns[4].Name = "Riesgo Malware"
$grid.Columns[5].Name = "Recomendacion"
$grid.Columns[6].Name = "Ruta"
$grid.Columns[7].Name = "Descripcion"
$grid.Columns[8].Name = "Mod"

$grid.Columns[0].FillWeight = 10 # Servicio
$grid.Columns[1].FillWeight = 6  # Estado
$grid.Columns[2].FillWeight = 7  # Inicio
$grid.Columns[3].FillWeight = 6  # RAM
$grid.Columns[4].FillWeight = 10 # Riesgo
$grid.Columns[5].FillWeight = 18 # Recomendacion
$grid.Columns[6].FillWeight = 20 # Ruta
$grid.Columns[7].FillWeight = 20 # Descripcion
$grid.Columns[8].FillWeight = 3  # Mod

$form.Controls.Add($grid)

# =========================
# BOTON: ANALIZAR
# =========================
$btnAnalizar = New-Object System.Windows.Forms.Button
$btnAnalizar.Text = "Analizar Sistema"
$btnAnalizar.Size = New-Object System.Drawing.Size(145, 45)
$btnAnalizar.Location = New-Object System.Drawing.Point(15, 510)
$btnAnalizar.BackColor = [System.Drawing.Color]::LightBlue
$btnAnalizar.Font = New-Object System.Drawing.Font("Segoe UI", 9, [System.Drawing.FontStyle]::Bold)
$form.Controls.Add($btnAnalizar)

$btnAnalizar.Add_Click({
        $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
        $grid.Rows.Clear()
        $backup = CargarBackup

        $cimServicios = Get-CimInstance Win32_Service
        $cimIndex = @{}
        foreach ($c in $cimServicios) { $cimIndex[$c.Name] = $c }

        $servicios = Get-Service | Sort-Object Status -Descending

        foreach ($svc in $servicios) {
            $cim = $cimIndex[$svc.Name]
            if (-not $cim) { continue }

            $inicio = $cim.StartMode
            $estado = $svc.Status.ToString()
            $desc = if ($cim.Description) { $cim.Description } else { "" }
            $ruta = if ($cim.PathName) { $cim.PathName } else { "" }
            $recomendacion = ObtenerRecomendacion $svc.Name
            $modificado = if ($backup.psobject.properties.Match($svc.Name).Count -gt 0) { "Si" } else { "No" }
        
            # Calcular RAM
            $ramMB = "0.00"
            if ($cim.ProcessId -and $cim.ProcessId -gt 0) {
                $proc = Get-Process -Id $cim.ProcessId -ErrorAction SilentlyContinue
                if ($proc) {
                    $ramMB = "{0:N2}" -f ($proc.WorkingSet64 / 1MB)
                }
            }

            # Evaluar Riesgo de Malware
            $riesgo = "Bajo"
            if ([string]::IsNullOrWhiteSpace($ruta)) {
                $riesgo = "Dudoso (Sin Ruta)"
            }
            elseif ($ruta -match "(?i)appdata|temp|programdata|users") {
                $riesgo = "ALTO (Ruta de usuario/temp)"
            }
            elseif (-not ($ruta -match "(?i)windows|program files|msocache")) {
                $riesgo = "Medio (Ruta no estándar)"
            }
        
            if ([string]::IsNullOrWhiteSpace($desc) -and $riesgo -ne "Bajo") {
                $riesgo = "ALTO (Sin desc. y ruta dudosa)"
            }

            $rowIndex = $grid.Rows.Add($svc.Name, $estado, $inicio, $ramMB, $riesgo, $recomendacion, $ruta, $desc, $modificado)
            $row = $grid.Rows[$rowIndex]

            # Colorear fila completa segun recomendación
            if ($recomendacion -like "*[CRITICO]*") {
                $row.DefaultCellStyle.BackColor = [System.Drawing.Color]::MistyRose
            }
            elseif ($recomendacion -like "*[SEGURO]*") {
                $row.DefaultCellStyle.BackColor = [System.Drawing.Color]::Honeydew
            }
            elseif ($recomendacion -like "*[OPCIONAL]*") {
                $row.DefaultCellStyle.BackColor = [System.Drawing.Color]::LemonChiffon
            }

            # Colorear celda de Malware
            if ($riesgo -like "*ALTO*") {
                $row.Cells["Riesgo Malware"].Style.BackColor = [System.Drawing.Color]::DarkRed
                $row.Cells["Riesgo Malware"].Style.ForeColor = [System.Drawing.Color]::White
                $row.Cells["Riesgo Malware"].Style.Font = New-Object System.Drawing.Font("Segoe UI", 8, [System.Drawing.FontStyle]::Bold)
            }
            elseif ($riesgo -like "*Medio*" -or $riesgo -like "*Dudoso*") {
                $row.Cells["Riesgo Malware"].Style.BackColor = [System.Drawing.Color]::Orange
                $row.Cells["Riesgo Malware"].Style.ForeColor = [System.Drawing.Color]::Black
            }
        }
        $form.Cursor = [System.Windows.Forms.Cursors]::Default
    })

# =========================
# BOTON: DESACTIVAR INDIVIDUAL
# =========================
$btnDisable = New-Object System.Windows.Forms.Button
$btnDisable.Text = "Desactivar Seleccionado"
$btnDisable.Size = New-Object System.Drawing.Size(185, 45)
$btnDisable.Location = New-Object System.Drawing.Point(175, 510)
$form.Controls.Add($btnDisable)

$btnDisable.Add_Click({
        if ($grid.SelectedRows.Count -eq 0) {
            [System.Windows.Forms.MessageBox]::Show("Selecciona un servicio de la lista primero.", "Aviso")
            return
        }

        $svcName = $grid.SelectedRows[0].Cells["Servicio"].Value
        $recomendacion = $grid.SelectedRows[0].Cells["Recomendacion"].Value

        if ($recomendacion -like "*[CRITICO]*") {
            [System.Windows.Forms.MessageBox]::Show(
                "PELIGRO: '$svcName' es critico para Windows 11.`n`nDesactivarlo puede causar pantalla azul, perdida de red o imposibilidad de iniciar sesion.",
                "Bloqueo de Seguridad", "OK", "Error"
            )
            return
        }

        $confirm = [System.Windows.Forms.MessageBox]::Show(
            "Realmente quieres desactivar el servicio '$svcName'?",
            "Confirmar Desactivacion", "YesNo", "Warning"
        )
        if ($confirm -ne "Yes") { return }

        $backup = CargarBackup
        $servicio = Get-Service -Name $svcName -ErrorAction SilentlyContinue

        if ($servicio) {
            if ($backup.psobject.properties.Match($svcName).Count -eq 0) {
                $cim = Get-CimInstance Win32_Service -Filter "Name='$svcName'"
                $dataBackup = [PSCustomObject]@{ StartType = $cim.StartMode; Status = $servicio.Status.ToString() }
                $backup | Add-Member -MemberType NoteProperty -Name $svcName -Value $dataBackup -Force
            }

            sc.exe config $svcName start= disabled | Out-Null
            Stop-Service $svcName -Force -ErrorAction SilentlyContinue
            GuardarBackup $backup

            $grid.SelectedRows[0].Cells["Estado"].Value = "Stopped"
            $grid.SelectedRows[0].Cells["Inicio"].Value = "Disabled"
            $grid.SelectedRows[0].Cells["Mod"].Value = "Si"
            $grid.SelectedRows[0].DefaultCellStyle.BackColor = [System.Drawing.Color]::Honeydew
            $grid.SelectedRows[0].DefaultCellStyle.ForeColor = [System.Drawing.Color]::Black

            [System.Windows.Forms.MessageBox]::Show("Servicio '$svcName' desactivado con exito.", "Listo", "OK", "Information")
        }
    })

# =========================
# LOGICA DE PERFILES
# =========================
function AplicarPerfilSeguro($lista, $nombrePerfil) {
    $confirm = [System.Windows.Forms.MessageBox]::Show(
        "Aplicar perfil de optimizacion: $nombrePerfil?`n`nEsto desactivara varios servicios. Se creara copia de seguridad automaticamente.",
        "Confirmar Perfil", "YesNo", "Warning"
    )
    if ($confirm -ne "Yes") { return }

    $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
    $backup = CargarBackup
    $contador = 0

    foreach ($svcName in $lista) {
        if ($svcName -in $ServiciosCriticos) { continue }
        $servicio = Get-Service -Name $svcName -ErrorAction SilentlyContinue
        if ($servicio -and $servicio.StartType -ne "Disabled") {
            if ($backup.psobject.properties.Match($svcName).Count -eq 0) {
                $cim = Get-CimInstance Win32_Service -Filter "Name='$svcName'"
                $dataBackup = [PSCustomObject]@{ StartType = $cim.StartMode; Status = $servicio.Status.ToString() }
                $backup | Add-Member -MemberType NoteProperty -Name $svcName -Value $dataBackup -Force
            }
            sc.exe config $svcName start= disabled | Out-Null
            Stop-Service $svcName -Force -ErrorAction SilentlyContinue
            $contador++
        }
    }

    GuardarBackup $backup
    $form.Cursor = [System.Windows.Forms.Cursors]::Default
    [System.Windows.Forms.MessageBox]::Show("Perfil '$nombrePerfil' aplicado.`nSe desactivaron $contador servicios.", "Completado", "OK", "Information")
    $btnAnalizar.PerformClick()
}

# =========================
# BOTONES: PERFILES
# =========================
$btnGaming = New-Object System.Windows.Forms.Button
$btnGaming.Text = "Modo Gaming (Max FPS)"
$btnGaming.Size = New-Object System.Drawing.Size(195, 45)
$btnGaming.Location = New-Object System.Drawing.Point(378, 510)
$form.Controls.Add($btnGaming)
$btnGaming.Add_Click({ AplicarPerfilSeguro $ServiciosGaming "Gaming (Agresivo)" })

$btnDev = New-Object System.Windows.Forms.Button
$btnDev.Text = "Modo Diario/Dev (Seguro)"
$btnDev.Size = New-Object System.Drawing.Size(195, 45)
$btnDev.Location = New-Object System.Drawing.Point(590, 510)
$form.Controls.Add($btnDev)
$btnDev.Add_Click({ AplicarPerfilSeguro $ServiciosSeguros "Diario / Dev" })

# =========================
# BOTON: RESTAURAR
# =========================
$btnRestore = New-Object System.Windows.Forms.Button
$btnRestore.Text = "Restaurar Copia de Seguridad"
$btnRestore.Size = New-Object System.Drawing.Size(205, 45)
$btnRestore.Location = New-Object System.Drawing.Point(808, 510)
$btnRestore.BackColor = [System.Drawing.Color]::MistyRose
$form.Controls.Add($btnRestore)

$btnRestore.Add_Click({
        $backup = CargarBackup
        $propiedades = @($backup.psobject.properties | Where-Object { $_.Name -ne "" })

        if ($propiedades.Count -eq 0) {
            [System.Windows.Forms.MessageBox]::Show("El archivo de seguridad esta vacio. No hay nada que restaurar.", "Aviso", "OK", "Information")
            return
        }

        $confirm = [System.Windows.Forms.MessageBox]::Show(
            "Restaurar TODOS los servicios modificados a su estado original?",
            "Restaurar Sistema", "YesNo", "Question"
        )
        if ($confirm -ne "Yes") { return }

        $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor

        foreach ($prop in $propiedades) {
            $svcName = $prop.Name
            $config = $prop.Value
            $startArg = "demand"
            switch ($config.StartType) {
                "Auto" { $startArg = "auto" }
                "Manual" { $startArg = "demand" }
                "Disabled" { $startArg = "disabled" }
                "Boot" { $startArg = "boot" }
                "System" { $startArg = "system" }
            }
            sc.exe config $svcName start= $startArg | Out-Null
            if ($config.Status -eq "Running") { Start-Service $svcName -ErrorAction SilentlyContinue }
        }

        $form.Cursor = [System.Windows.Forms.Cursors]::Default
        [System.Windows.Forms.MessageBox]::Show("Restauracion finalizada con exito.", "Restaurar", "OK", "Information")
        $btnAnalizar.PerformClick()
    })

# =========================
# LABELS: LEYENDA
# =========================
$lblInfo = New-Object System.Windows.Forms.Label
$lblInfo.Text = "Guia: [CRITICO]=Nunca tocar  |  [SEGURO]=Puede desactivarse sin riesgo  |  [OPCIONAL]=Solo si no usas esa funcion  |  [NEUTRAL]=Evaluar"
$lblInfo.AutoSize = $true
$lblInfo.Location = New-Object System.Drawing.Point(15, 568)
$lblInfo.Font = New-Object System.Drawing.Font("Segoe UI", 8, [System.Drawing.FontStyle]::Italic)
$lblInfo.ForeColor = [System.Drawing.Color]::DimGray
$form.Controls.Add($lblInfo)

$lblColores = New-Object System.Windows.Forms.Label
$lblColores.Text = "Riesgo Malware: ROJO=Alto   NARANJA=Medio/Dudoso | Recomendación: ROJO=Critico   VERDE=Seguro   AMARILLO=Opcional"
$lblColores.AutoSize = $true
$lblColores.Location = New-Object System.Drawing.Point(15, 588)
$lblColores.Font = New-Object System.Drawing.Font("Segoe UI", 8, [System.Drawing.FontStyle]::Italic)
$lblColores.ForeColor = [System.Drawing.Color]::DimGray
$form.Controls.Add($lblColores)

# START
$form.ShowDialog()
