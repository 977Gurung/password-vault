#Requires -Version 7.6
<#
.SYNOPSIS Code-behind for the Dashboard: totals, security status, quick actions, recent and favourite entries.
.DESCRIPTION Titles, usernames and dates only. Passwords are never shown or decrypted for display here.
#>
Set-StrictMode -Version Latest

$script:DP = $null

function Get-PVDashboardControl { param([string] $Name) return $script:DP.Root.FindName($Name) }

function ConvertTo-PVDashboardItem {
    param($View)
    $when = if ($View.ModifiedUtc) { ([DateTime]$View.ModifiedUtc).ToLocalTime().ToString('d') } else { '' }
    $parts = @($View.Username, $View.Category, $when) | Where-Object { $_ }
    return [pscustomobject]@{ IdHex = $View.IdHex; Title = $View.Title; Subtitle = ($parts -join '  ·  ') }
}

function Invoke-PVDashboardNavigate {
    param([string] $Key, [string] $IdHex = '', [string] $Command = '')
    $dp = $script:DP
    if ($null -eq $dp -or $null -eq $dp.OnNavigate) { return }
    $nav = $dp.OnNavigate
    & $nav $Key $IdHex $Command      # may replace this page: don't touch $script:DP afterwards
}

function Update-PVDashboardPage {
    $dp = $script:DP
    if ($null -eq $dp) { return }
    try { $d = Get-PVDashboardData -Context $dp.Context }
    catch {
        if ($dp.OnError) { try { & $dp.OnError $_ } catch { } }
        (Get-PVDashboardControl 'GreetingText').Text = "The dashboard couldn't be loaded. Details are in the application log."
        return
    }
    $count = $d.Credentials
    (Get-PVDashboardControl 'GreetingText').Text = if ($count -eq 0) { 'Your vault is empty. Start by adding a credential.' } else { "Your vault holds $count credential$(if ($count -ne 1) { 's' })." }
    (Get-PVDashboardControl 'CountCredentials').Text = [string]$d.Credentials
    (Get-PVDashboardControl 'CountFavorites').Text = [string]$d.FavoriteCount
    (Get-PVDashboardControl 'CountCategories').Text = [string]$d.Categories
    (Get-PVDashboardControl 'CountAttention').Text = if ($null -eq $d.NeedAttention) { '-' } else { [string]$d.NeedAttention }

    $panel = Get-PVDashboardControl 'StatusPanel'
    $panel.Children.Clear()
    foreach ($line in @(Get-PVSecurityStatusLines -Data $d)) {
        $row = [System.Windows.Controls.DockPanel]::new()
        $row.Margin = [System.Windows.Thickness]::new(0, 3, 0, 3)
        $icon = [System.Windows.Controls.TextBlock]::new()
        $icon.SetResourceReference([System.Windows.Controls.TextBlock]::FontFamilyProperty, 'Font.Icons')
        $icon.Text = [string][char]$(switch ($line.Level) { 'Danger' { 0xEA39 } 'Warning' { 0xE7BA } default { 0xE73E } })
        $icon.Width = 24
        $icon.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, $(switch ($line.Level) { 'Danger' { 'Brush.Danger' } 'Warning' { 'Brush.Warning' } default { 'Brush.Success' } }))
        [System.Windows.Controls.DockPanel]::SetDock($icon, [System.Windows.Controls.Dock]::Left)
        $text = [System.Windows.Controls.TextBlock]::new()
        $text.Text = $line.Text
        $text.TextWrapping = 'Wrap'
        $text.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, 'Brush.TextPrimary')
        $null = $row.Children.Add($icon)
        $null = $row.Children.Add($text)
        $null = $panel.Children.Add($row)
    }

    $recent = @($d.Recent | ForEach-Object { ConvertTo-PVDashboardItem $_ })
    $favs = @($d.Favorites | ForEach-Object { ConvertTo-PVDashboardItem $_ })
    (Get-PVDashboardControl 'RecentList').ItemsSource = $recent
    (Get-PVDashboardControl 'FavoriteList').ItemsSource = $favs
    (Get-PVDashboardControl 'RecentEmpty').Visibility = if ($recent.Count -eq 0) { 'Visible' } else { 'Collapsed' }
    (Get-PVDashboardControl 'FavoriteEmpty').Visibility = if ($favs.Count -eq 0) { 'Visible' } else { 'Collapsed' }
}

function New-PVDashboardPage {
    <#
    .PARAMETER OnNavigate  & $OnNavigate <page key> <credential id hex or ''> <vault page command or ''>
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $UiDirectory,
        [Parameter(Mandatory)] $Context,
        [scriptblock] $OnNavigate,
        [scriptblock] $OnError
    )
    $root = Import-PVXaml -Path (Join-Path $UiDirectory 'DashboardPage.xaml')
    $script:DP = @{ Root = $root; Context = $Context; OnNavigate = $OnNavigate; OnError = $OnError }

    (Get-PVDashboardControl 'TileCredentials').Add_Click({ Invoke-PVDashboardNavigate 'AllCredentials' })
    (Get-PVDashboardControl 'TileFavorites').Add_Click({ Invoke-PVDashboardNavigate 'Favorites' })
    (Get-PVDashboardControl 'TileCategories').Add_Click({ Invoke-PVDashboardNavigate 'Categories' })
    (Get-PVDashboardControl 'TileHealth').Add_Click({ Invoke-PVDashboardNavigate 'Health' })
    (Get-PVDashboardControl 'ActionNew').Add_Click({ Invoke-PVDashboardNavigate 'AllCredentials' '' 'New' })
    (Get-PVDashboardControl 'ActionGenerate').Add_Click({ Invoke-PVDashboardNavigate 'Generator' })
    (Get-PVDashboardControl 'ActionBackup').Add_Click({ Invoke-PVDashboardNavigate 'Backup' })
    (Get-PVDashboardControl 'ActionHealth').Add_Click({ Invoke-PVDashboardNavigate 'Health' })

    foreach ($name in 'RecentList', 'FavoriteList') {
        $list = Get-PVDashboardControl $name
        # Open on click or Enter, not on selection, so arrow keys can move through the list.
        $list.Add_MouseLeftButtonUp({
            param($sender, $e)
            $item = $sender.SelectedItem
            if ($null -ne $item) { Invoke-PVDashboardNavigate 'AllCredentials' $item.IdHex }
        })
        $list.Add_KeyDown({
            param($sender, $e)
            if ($e.Key -ne [System.Windows.Input.Key]::Enter) { return }
            $item = $sender.SelectedItem
            if ($null -ne $item) { $e.Handled = $true; Invoke-PVDashboardNavigate 'AllCredentials' $item.IdHex }
        })
    }

    Update-PVDashboardPage
    return $root
}

function Close-PVDashboardPage {
    [CmdletBinding()]
    param()
    if ($null -eq $script:DP) { return }
    foreach ($n in 'RecentList', 'FavoriteList') { $script:DP.Root.FindName($n).ItemsSource = $null }
    $script:DP = $null
}

Export-ModuleMember -Function New-PVDashboardPage, Close-PVDashboardPage
