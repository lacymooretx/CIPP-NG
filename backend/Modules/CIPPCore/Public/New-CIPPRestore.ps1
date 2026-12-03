function New-CIPPRestore {
    [CmdletBinding()]
    param (
        $TenantFilter,
        $Type = 'Scheduled',
        $RestoreValues,
        $APIName = 'CIPP Restore',
        $Headers
    )

    Write-Information "Scheduled Restore psproperties: $(([pscustomobject]$RestoreValues).psobject.Properties)"
    Write-LogMessage -headers $Headers -API $APINAME -message 'Restored backup' -Sev 'Debug'

    # Aspendora fork addition (Vikunja CIPP-23): opt-in safe restore-as-new. Only taken when the caller
    # sends safeRestore = true; without it the default restore below runs exactly as before.
    # A string compare, so 'true'/'True'/$true match and 'false' does not, without a helper the item-selection tests do not load.
    if ("$(([pscustomobject]$RestoreValues).safeRestore)" -eq 'true') {
        $SelectedTypes = ([pscustomobject]$RestoreValues).psobject.Properties | Where-Object { $_.Value -eq $true -and $_.Name -notin 'email', 'webhook', 'psa', 'backup', 'overwrite', 'items', 'safeRestore' } | Select-Object -ExpandProperty Name
        Write-Information "Safe restore-as-new of $($RestoreValues.backup) for tenant $TenantFilter"
        return New-CIPPSafeRestore -TenantFilter $TenantFilter -BackupName $RestoreValues.backup -Types $SelectedTypes -Headers $Headers -APIName $APIName
    }

    # Optional per-category item selection; a category without an entry restores everything in it.
    $ItemSelection = if ($RestoreValues.items) { [pscustomobject]$RestoreValues.items }
    $RestoreData = foreach ($ScheduledBackup in ([pscustomobject]$RestoreValues).psobject.Properties | Where-Object { $_.Value -eq $true -and $_.Name -notin 'email', 'webhook', 'psa', 'backup', 'overwrite', 'items', 'safeRestore' } | Select-Object -ExpandProperty Name) {
        Write-Information "Restoring $ScheduledBackup for tenant $TenantFilter"
        $TaskParams = @{ Task = $ScheduledBackup; TenantFilter = $TenantFilter; backup = $RestoreValues.backup; overwrite = $RestoreValues.overwrite; Headers = $Headers; APIName = $APIName }
        if ($ItemSelection -and $null -ne $ItemSelection.PSObject.Properties[$ScheduledBackup]) { $TaskParams.Items = @($ItemSelection.$ScheduledBackup) }
        New-CIPPRestoreTask @TaskParams
    }
    return $RestoreData
}
