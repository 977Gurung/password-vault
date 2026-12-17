#Requires -Version 7.6
<#
.SYNOPSIS Code-behind for the Password Health page. Shows titles and issue descriptions only, never passwords.
#>
Set-StrictMode -Version Latest

$script:HP = $null

function Get-PVHealthControl { param([string] $Name) return $script:HP.Root.FindName($Name) }

function Update-PVHealthPage {
    $hp = $script:HP
    if ($null -eq $hp) { return }
    try { $h = Get-PVPasswordHealth -Context $hp.Context }
    catch {
        if ($hp.OnError) { try { & $hp.OnError $_ } catch { } }
        (Get-PVHealthControl 'SummaryText').Text = 'The check could not run. Details are in the application log.'
        return
    }
    $c = $h.Counts
    (Get-PVHealthControl 'CountWeak').Text = [string]$c['Weak']
    (Get-PVHealthControl 'CountReused').Text = [string]$c['Duplicate']
    (Get-PVHealthControl 'CountSimilar').Text = [string]$c['LikelyReused']
    (Get-PVHealthControl 'CountOld').Text = [string]$c['Old']
    (Get-PVHealthControl 'CountIncomplete').Text = [string]($c['NoPassword'] + $c['MissingUsername'] + $c['MissingUrl'])

    $items = @($h.Items)
    (Get-PVHealthControl 'IssueList').ItemsSource = $items
    (Get-PVHealthControl 'AllGoodText').Visibility = if ($items.Count -eq 0) { 'Visible' } else { 'Collapsed' }
    $text = "Checked $($h.Checked) entr$(if ($h.Checked -eq 1) { 'y' } else { 'ies' }); $($items.Count) need$(if ($items.Count -eq 1) { 's' }) attention. Double-click an entry to edit it."
    if ($c['Damaged'] -gt 0) { $text += "  $($c['Damaged']) damaged entr$(if ($c['Damaged'] -eq 1) { 'y' } else { 'ies' }): restore from a backup." }
    (Get-PVHealthControl 'SummaryText').Text = $text
}

function Invoke-PVHealthEdit {
    $hp = $script:HP
    $item = (Get-PVHealthControl 'IssueList').SelectedItem
    if ($null -eq $item -or 'Damaged' -in $item.Kinds) { return }
    try {
        $saved = Show-PVCredentialEditor -UiDirectory $hp.UiDirectory -Context $hp.Context -Owner $hp.Owner -IdHex $item.IdHex -Theme $hp.Theme -OnError $hp.OnError
        if ($saved -and $script:HP) {
            Update-PVHealthPage
            if ($hp.OnChanged) { & $hp.OnChanged }
        }
    }
    catch { if ($hp.OnError) { try { & $hp.OnError $_ } catch { } } }
}

function New-PVHealthPage {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $UiDirectory,
        [Parameter(Mandatory)] $Context,
        $Owner,
        [string] $Theme = 'Dark',
        [scriptblock] $OnChanged,
        [scriptblock] $OnError
    )
    $root = Import-PVXaml -Path (Join-Path $UiDirectory 'HealthPage.xaml')
    $script:HP = @{ Root = $root; Context = $Context; Owner = $Owner; Theme = $Theme; UiDirectory = $UiDirectory; OnChanged = $OnChanged; OnError = $OnError }

    (Get-PVHealthControl 'RefreshButton').Add_Click({ Update-PVHealthPage })
    $list = Get-PVHealthControl 'IssueList'
    $list.Add_MouseDoubleClick({ Invoke-PVHealthEdit })
    $list.Add_KeyDown({
        param($sender, $e)
        if ($e.Key -eq [System.Windows.Input.Key]::Enter) { Invoke-PVHealthEdit; $e.Handled = $true }
    })
    $root.Add_PreviewKeyDown({
        param($sender, $e)
        if ($e.Key -eq [System.Windows.Input.Key]::F5) { Update-PVHealthPage; $e.Handled = $true }
    })
    Update-PVHealthPage
    return $root
}

function Close-PVHealthPage {
    [CmdletBinding()]
    param()
    if ($null -eq $script:HP) { return }
    $script:HP.Root.FindName('IssueList').ItemsSource = $null
    $script:HP = $null
}

Export-ModuleMember -Function New-PVHealthPage, Close-PVHealthPage
