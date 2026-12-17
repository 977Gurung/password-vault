#Requires -Version 7.6
<#
.SYNOPSIS
    Code-behind for the main shell window: XAML loading, theme switching,
    navigation and keyboard shortcuts.

.DESCRIPTION
    UI layer only. Talks to services through the functions passed in by Main.ps1.
    It never touches the database or key material (architecture rule).
#>
Set-StrictMode -Version Latest

$script:Shell = $null   # live window state while the shell is open
$script:CurrentTheme = 'Dark'
$script:DialogOwner = $null
$script:UiRoot = $PSScriptRoot

$script:PageInfo = [ordered]@{
    Dashboard      = @{ Title = 'Dashboard';          Phase = 6; Text = 'Totals, recent and favourite credentials, last unlock time and vault security status. Passwords are never shown here.' }
    AllCredentials = @{ Title = 'All Credentials';    Phase = 3; Text = 'Searchable list of every credential, with copy, view, edit, duplicate and delete.' }
    Favorites      = @{ Title = 'Favorites';          Phase = 3; Text = 'Credentials you marked as favourites.' }
    Categories     = @{ Title = 'Categories';         Phase = 3; Text = 'Create, rename and delete categories. Category names are stored encrypted.' }
    Generator      = @{ Title = 'Password Generator'; Phase = 4; Text = 'Cryptographically secure passwords and passphrases, with a strength estimate.' }
    Health         = @{ Title = 'Password Health';    Phase = 4; Text = 'Weak, reused, old and incomplete entries. Checked locally, never sent anywhere.' }
    Backup         = @{ Title = 'Backup & Restore';   Phase = 5; Text = 'Encrypted, versioned backups, and validated restore.' }
    Settings       = @{ Title = 'Settings';           Phase = 4; Text = 'Auto-lock, clipboard, theme and other preferences.' }
}

function Import-PVXaml {
    <#
    .SYNOPSIS Parses a XAML file with the WPF XamlReader. XAML is static app content only.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Path)

    $text = Get-Content -LiteralPath $Path -Raw
    $stringReader = [System.IO.StringReader]::new($text)
    $settings = [System.Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $xmlReader = [System.Xml.XmlReader]::Create($stringReader, $settings)
    try {
        return [System.Windows.Markup.XamlReader]::Load($xmlReader)
    }
    finally {
        $xmlReader.Dispose()
        $stringReader.Dispose()
    }
}

$script:AppIcon = $null

function Get-PVAppIcon {
    <#
    .SYNOPSIS
        The app icon (title bar, taskbar, Alt+Tab) from Assets\PasswordVault.ico, loaded once.
        WPF picks the best of its 9 sizes for each place. Returns $null if the file is missing,
        so a lost icon never stops the app.
    #>
    if ($null -eq $script:AppIcon) {
        $path = Join-Path $script:UiRoot 'Assets/PasswordVault.ico'
        if (-not (Test-Path -LiteralPath $path)) { return $null }
        $decoder = [System.Windows.Media.Imaging.IconBitmapDecoder]::new([Uri]::new($path), [System.Windows.Media.Imaging.BitmapCreateOptions]::None, [System.Windows.Media.Imaging.BitmapCacheOption]::OnLoad)
        $frame = $decoder.Frames | Sort-Object { $_.PixelWidth } -Descending | Select-Object -First 1
        $frame.Freeze()
        $script:AppIcon = $frame
    }
    return $script:AppIcon
}

function Set-PVTheme {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Window,
        [Parameter(Mandatory)][ValidateSet('Light', 'Dark')][string] $Theme,
        [Parameter(Mandatory)][string] $ThemeDirectory
    )

    if ($Window -is [System.Windows.Window] -and $null -eq $Window.Icon) { $Window.Icon = Get-PVAppIcon }
    $dictionaries = $Window.Resources.MergedDictionaries
    $themeDict = Import-PVXaml -Path (Join-Path $ThemeDirectory "$Theme.xaml")
    if ($dictionaries.Count -eq 0) {
        $dictionaries.Add($themeDict)
        $dictionaries.Add((Import-PVXaml -Path (Join-Path $ThemeDirectory 'Styles.xaml')))
    }
    else {
        $dictionaries[0] = $themeDict   # styles use DynamicResource, so they pick up the swap
    }

    $script:CurrentTheme = $Theme
    $label = $Window.FindName('ThemeButtonText')
    if ($label) { $label.Text = if ($Theme -eq 'Dark') { 'Light theme' } else { 'Dark theme' } }
}

function New-PVPlaceholderPage {
    param([Parameter(Mandatory)][string] $Key)

    $info = $script:PageInfo[$Key]
    $panel = [System.Windows.Controls.StackPanel]::new()
    $panel.MaxWidth = 760
    $panel.HorizontalAlignment = 'Left'

    $title = [System.Windows.Controls.TextBlock]::new()
    $title.Text = $info.Title
    $title.SetResourceReference([System.Windows.FrameworkElement]::StyleProperty, 'Text.PageTitle')
    $null = $panel.Children.Add($title)

    $body = [System.Windows.Controls.TextBlock]::new()
    $body.Text = $info.Text
    $body.SetResourceReference([System.Windows.FrameworkElement]::StyleProperty, 'Text.Body')
    $null = $panel.Children.Add($body)

    $note = [System.Windows.Controls.TextBlock]::new()
    $note.Text = "Built in Phase $($info.Phase)."
    $note.Margin = [System.Windows.Thickness]::new(0, 16, 0, 0)
    $note.SetResourceReference([System.Windows.FrameworkElement]::StyleProperty, 'Text.Body')
    $null = $panel.Children.Add($note)

    return $panel
}

function Show-PVDialog {
    <#
    .SYNOPSIS
        Themed message or confirmation dialog used everywhere instead of the Windows message box.
    .PARAMETER Buttons  OK, or YesNo. YesNo returns 'Yes' only when the primary button is pressed.
    .PARAMETER YesText  Label for the primary button, naming the action ("Delete", "Restore").
    .PARAMETER Destructive  Makes Cancel the default button, so Enter never confirms a destructive action.
    .OUTPUTS 'OK', 'Yes' or 'No'
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Heading,
        [string] $Message = '',
        [ValidateSet('Info', 'Warning', 'Error', 'Question', 'Success', 'App')][string] $Kind = 'Info',
        [ValidateSet('OK', 'YesNo')][string] $Buttons = 'OK',
        [string] $YesText = 'Yes',
        [string] $NoText = 'Cancel',
        [switch] $Destructive,
        $Owner
    )
    $w = Import-PVXaml -Path (Join-Path $script:UiRoot 'DialogWindow.xaml')
    Set-PVTheme -Window $w -Theme $script:CurrentTheme -ThemeDirectory (Join-Path $script:UiRoot 'Themes')
    if (-not $Owner) { $Owner = $script:DialogOwner }
    if ($Owner -and $Owner.IsVisible) { $w.Owner = $Owner } else { $w.WindowStartupLocation = 'CenterScreen' }

    $icon = $w.FindName('IconGlyph')
    if ($Kind -eq 'App') {
        $icon.Visibility = 'Collapsed'
        $w.FindName('AppImage').Visibility = 'Visible'
    }
    else {
        $glyph = @{ Info = 0xE946; Warning = 0xE7BA; Error = 0xEA39; Question = 0xE9CE; Success = 0xE73E }[$Kind]
        $brush = @{ Info = 'Brush.Accent'; Warning = 'Brush.Warning'; Error = 'Brush.Danger'; Question = 'Brush.Accent'; Success = 'Brush.Success' }[$Kind]
        $icon.Text = [string][char]$glyph
        $icon.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, $brush)
    }
    $w.FindName('HeadingText').Text = $Heading
    $msg = $w.FindName('MessageText')
    $msg.Text = $Message
    if (-not $Message) { $msg.Visibility = 'Collapsed' }

    $primary = $w.FindName('PrimaryButton')
    $secondary = $w.FindName('SecondaryButton')
    $state = @{ Answer = $(if ($Buttons -eq 'OK') { 'OK' } else { 'No' }) }
    if ($Buttons -eq 'OK') {
        $primary.Content = 'OK'
        $primary.IsDefault = $true
        $primary.IsCancel = $true
        $secondary.Visibility = 'Collapsed'
    }
    else {
        $primary.Content = $YesText
        $secondary.Content = $NoText
        if ($Destructive) {
            $secondary.IsDefault = $true
            $primary.SetResourceReference([System.Windows.Controls.Control]::BackgroundProperty, 'Brush.Danger')
        }
        else { $primary.IsDefault = $true }
    }
    # These handlers use only local variables, never this module's functions, so GetNewClosure is safe here.
    $primary.Add_Click({ $state.Answer = $(if ($Buttons -eq 'OK') { 'OK' } else { 'Yes' }); $w.Close() }.GetNewClosure())
    $secondary.Add_Click({ $state.Answer = 'No'; $w.Close() }.GetNewClosure())
    $w.Add_ContentRendered({ $null = if ($Destructive -and $Buttons -eq 'YesNo') { $secondary.Focus() } else { $primary.Focus() } }.GetNewClosure())
    $null = $w.ShowDialog()
    return $state.Answer
}

function Set-PVDialogOwner {
    <# .SYNOPSIS Window that owns dialogs shown without an explicit owner (the login or main window). #>
    [CmdletBinding()]
    param($Window)
    $script:DialogOwner = $Window
}

function Show-PVAbout {
    <# .SYNOPSIS Minimal About dialog: name, version, one line on what it is, author.
       Name, description and copyright come from config/Product.json (passed in as
       $script:Shell.Product), so rebranding a fork touches only that file. #>
    $version = if ($script:Shell -and $script:Shell.AppVersion) { $script:Shell.AppVersion } else { 'unknown' }
    # Hashtable indexing (not dot-access) so a missing Product key is $null, not a
    # StrictMode error.
    $product = if ($script:Shell -is [hashtable]) { $script:Shell['Product'] } elseif ($script:Shell) { $script:Shell.Product } else { $null }

    $heading   = if ($product -and $product.productName) { "$($product.productName)" } else { 'Password Vault' }
    $copyright = if ($product -and $product.copyright) { "$($product.copyright)" } else { "$([char]0x00A9) $((Get-Date).Year)" }

    $text = @(
        "Version $version"
        'An offline password vault. Everything is encrypted and stays on this PC.'
        ''
        $copyright
    ) -join "`n"
    $null = Show-PVDialog -Heading $heading -Message $text -Kind App
}

function Show-PVShortcutHelp {
    $text = @(
        'Ctrl+1 ... Ctrl+8    Go to a page (Dashboard ... Settings)'
        'Ctrl+F               Search      Esc  Clear search'
        'Ctrl+N               New credential'
        'Enter                Edit the selected credential'
        'Ctrl+D               Duplicate     Del  Delete'
        'Ctrl+C               Copy password     Ctrl+B  Copy username'
        'Ctrl+G               Generate a password (in the editor)'
        'F5                   Generate again / check again (Generator, Health)'
        'Ctrl+L               Lock the vault'
        'F1                   This list'
    ) -join "`n"
    $null = Show-PVDialog -Heading 'Keyboard shortcuts' -Message $text -Kind Info
}

function Invoke-PVShellError {
    param($ErrorRecord)
    if ($script:Shell -and $script:Shell.OnError) { try { & $script:Shell.OnError $ErrorRecord } catch { } }
    $e = $ErrorRecord.Exception
    while ($e.InnerException -and $e.Message -notmatch '^PV-') { $e = $e.InnerException }
    $text = if ($e.Message -match '^PV-') { $e.Message } else { 'Something went wrong. The details have been written to the application log.' }
    $null = Show-PVDialog -Heading "Something didn't work" -Message $text -Kind Warning
}

function Update-PVShellStatus {
    if ($null -eq $script:Shell -or $null -eq $script:Shell.Context) { return }
    try {
        $st = Get-PVVaultStatistics -Context $script:Shell.Context
        $text = "$($st.Credentials) credential(s)  ·  $($st.Favorites) favourite(s)  ·  $($st.Categories) categories"
        if ($st.Damaged -gt 0) { $text += "  ·  $($st.Damaged) damaged" }
        $script:Shell.Status.Text = $text
    }
    catch { }
}

function Close-PVShellPage {
    foreach ($fn in 'Close-PVVaultPage', 'Close-PVCategoriesPage', 'Close-PVGeneratorPage', 'Close-PVHealthPage', 'Close-PVSettingsPage', 'Close-PVBackupPage', 'Close-PVDashboardPage') {
        if (Get-Command $fn -ErrorAction SilentlyContinue) { & $fn }
    }
}

function Update-PVShellClipboardStatus {
    param([int] $SecondsLeft, [string] $Label)
    if ($null -eq $script:Shell) { return }
    $script:Shell.ClipText.Text = if ($SecondsLeft -gt 0) { "$Label copied. Clipboard clears in $SecondsLeft s" } else { '' }
}

function Set-PVShellTheme {
    param([ValidateSet('Light', 'Dark')][string] $Theme)
    $sh = $script:Shell
    if ($null -eq $sh -or $sh.Theme -eq $Theme) { return }
    $sh.Theme = $Theme
    Set-PVTheme -Window $sh.Window -Theme $Theme -ThemeDirectory $sh.ThemeDir
    & $sh.SetSetting 'ui.theme' $Theme
    & $sh.OnEvent 'ThemeChanged' @{ Theme = $Theme }
    if ($sh.PageKey) { Show-PVShellPage -Key $sh.PageKey }   # rebuild so dialogs pick up the theme
}

function Request-PVShellLock {
    <# .SYNOPSIS Closes the shell (and any dialog it owns) so Main locks the vault. #>
    param([string] $Reason = 'User')
    $sh = $script:Shell
    if ($null -eq $sh -or $sh.Result -eq 'Lock') { return }
    $sh.Result = 'Lock'
    $sh.LockReason = $Reason
    foreach ($w in @($sh.Window.OwnedWindows)) { try { $w.Close() } catch { } }
    $sh.Window.Close()
}

function Set-PVShellSecurity {
    <# .SYNOPSIS (Re)applies the vault's security settings: auto-lock and screen-capture protection. #>
    $sh = $script:Shell
    if ($null -eq $sh -or $null -eq $sh.Context -or $sh.Hwnd -eq [IntPtr]::Zero) { return }
    $sec = $sh.Context.SecuritySettings
    if ($null -eq $sec) { return }
    if ($sh.AutoLockStarted) {
        Update-PVAutoLockSettings -Minutes $sec['security.autoLockMinutes'] -LockOnMinimize $sec['security.lockOnMinimize']
    }
    else {
        Start-PVAutoLock -Window $sh.Window -Minutes $sec['security.autoLockMinutes'] -LockOnMinimize $sec['security.lockOnMinimize'] `
            -OnLock { param($reason) Request-PVShellLock -Reason $reason }
        $sh.AutoLockStarted = $true
    }
    $ok = [PasswordVault.Core.WindowsInterop]::SetCaptureProtection($sh.Hwnd, [bool]$sec['security.screenCaptureProtection'])
    if (-not $ok -and $sec['security.screenCaptureProtection']) {
        & $sh.OnEvent 'SettingsIssue' @{ Setting = 'security.screenCaptureProtection'; Issue = 'NotSupported' }
    }
}

function Show-PVShellPage {
    param([Parameter(Mandatory)][string] $Key)
    $sh = $script:Shell
    Close-PVShellPage
    $sh.PageKey = $Key
    $onChanged = { Update-PVShellStatus }
    try {
        if ($sh.Context -and $Key -eq 'Dashboard') {
            $sh.PageHost.Content = New-PVDashboardPage -UiDirectory $sh.UiDir -Context $sh.Context `
                -OnNavigate { param($page, $idHex, $command) Invoke-PVShellNavigate -Key $page -SelectIdHex $idHex -Command $command } -OnError $sh.OnError
        }
        elseif ($sh.Context -and $Key -in 'AllCredentials', 'Favorites') {
            $mode = if ($Key -eq 'Favorites') { 'Favorites' } else { 'All' }
            $sh.PageHost.Content = New-PVVaultPage -UiDirectory $sh.UiDir -Context $sh.Context -Owner $sh.Window -Mode $mode `
                -Search $sh.Search.Text -Theme $sh.Theme -OnChanged $onChanged -OnClipboard $sh.OnClipboard -OnError $sh.OnError
        }
        elseif ($sh.Context -and $Key -eq 'Categories') {
            $sh.PageHost.Content = New-PVCategoriesPage -UiDirectory $sh.UiDir -Context $sh.Context -OnChanged $onChanged -OnError $sh.OnError
        }
        elseif ($sh.Context -and $Key -eq 'Generator') {
            $sh.PageHost.Content = New-PVGeneratorPage -UiDirectory $sh.UiDir -Context $sh.Context -OnClipboard $sh.OnClipboard -OnError $sh.OnError
        }
        elseif ($sh.Context -and $Key -eq 'Health') {
            $sh.PageHost.Content = New-PVHealthPage -UiDirectory $sh.UiDir -Context $sh.Context -Owner $sh.Window -Theme $sh.Theme `
                -OnChanged $onChanged -OnError $sh.OnError
        }
        elseif ($sh.Context -and $Key -eq 'Backup') {
            $sh.PageHost.Content = New-PVBackupPage -UiDirectory $sh.UiDir -Context $sh.Context -Owner $sh.Window -Theme $sh.Theme `
                -OnRestored { Request-PVShellLock -Reason 'Restore' } -OnChanged $onChanged -OnEvent $sh.OnEvent -OnError $sh.OnError
        }
        elseif ($sh.Context -and $Key -eq 'Settings') {
            $sh.PageHost.Content = New-PVSettingsPage -UiDirectory $sh.UiDir -Context $sh.Context -GetSetting $sh.GetSetting -SetSetting $sh.SetSetting `
                -OnSecurityChanged { Set-PVShellSecurity } -OnThemeChanged { param($t) Set-PVShellTheme -Theme $t } `
                -OnEvent $sh.OnEvent -OnError $sh.OnError
        }
        else {
            $sh.PageHost.Content = New-PVPlaceholderPage -Key $Key
        }
    }
    catch {
        $sh.PageHost.Content = New-PVPlaceholderPage -Key $Key
        Invoke-PVShellError $_
    }
    Update-PVShellStatus
    & $sh.OnEvent 'NavigationChanged' @{ Page = $Key }
}

function Invoke-PVShellNavigate {
    <# .SYNOPSIS Switches page through the navigation list, optionally selecting a credential or running a page command. #>
    param([string] $Key, [string] $SelectIdHex, [string] $Command)
    $sh = $script:Shell
    if ($null -eq $sh) { return }
    if ($SelectIdHex -and $sh.Search.Text) { $sh.Search.Text = '' }   # the entry must not be hidden by a search
    foreach ($item in $sh.Nav.Items) {
        if ([string]$item.Tag -eq $Key) {
            if ($sh.Nav.SelectedItem -eq $item) { Show-PVShellPage -Key $Key } else { $sh.Nav.SelectedItem = $item }
            break
        }
    }
    if ($Key -in 'AllCredentials', 'Favorites') {
        if ($SelectIdHex) { Update-PVVaultPage -SelectIdHex $SelectIdHex }
        if ($Command) { Invoke-PVVaultPageCommand -Command $Command }
    }
}

function Show-PVShell {
    <#
    .SYNOPSIS
        Shows the main window modally and returns when it closes.

    .PARAMETER Settings
        Settings object from Import-PVSettings. Theme and window size changes are
        written back into it. The caller saves it.

    .PARAMETER OnEvent
        Script block called as & $OnEvent <EventCode> <hashtable of safe fields>, for logging.

    .OUTPUTS
        [pscustomobject] @{ Result = 'Lock' | 'Exit'; Reason = 'User' | 'Idle' | 'SessionLock' | ... }
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $UiDirectory,
        [Parameter(Mandatory)][pscustomobject] $Settings,
        [Parameter(Mandatory)][scriptblock] $GetSetting,
        [Parameter(Mandatory)][scriptblock] $SetSetting,
        [scriptblock] $OnEvent = { param($code, $fields) },
        [scriptblock] $OnError,
        [string] $StatusMessage = '',
        [string] $AppVersion = '',
        [string] $BuildBadge = '',
        $Product = $null,
        $Context
    )

    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase

    # Handlers run on the WPF dispatcher. They read shared state from module scope,
    # not through GetNewClosure(), which would cut them off from this module's
    # private functions.
    $script:Shell = @{
        ThemeDir   = Join-Path $UiDirectory 'Themes'
        GetSetting = $GetSetting
        SetSetting = $SetSetting
        OnEvent    = $OnEvent
        OnError    = $OnError
        Context    = $Context
        UiDir      = $UiDirectory
        PageKey    = ''
        Result     = 'Exit'
        LockReason = ''
        AppVersion = $AppVersion
        Product    = $Product
        Hwnd       = [IntPtr]::Zero
        AutoLockStarted = $false
        OnClipboard = { param($left, $label) Update-PVShellClipboardStatus -SecondsLeft $left -Label $label }
    }
    $script:Shell.Window   = Import-PVXaml -Path (Join-Path $UiDirectory 'ShellWindow.xaml')
    $script:Shell.Theme    = & $GetSetting 'ui.theme'
    $script:Shell.Nav      = $script:Shell.Window.FindName('NavList')
    $script:Shell.PageHost = $script:Shell.Window.FindName('PageHost')
    $script:Shell.Status   = $script:Shell.Window.FindName('StatusText')
    $script:Shell.ClipText = $script:Shell.Window.FindName('ClipboardText')

    $window = $script:Shell.Window
    Set-PVTheme -Window $window -Theme $script:Shell.Theme -ThemeDirectory $script:Shell.ThemeDir
    $window.Width  = & $GetSetting 'ui.windowWidth'
    $window.Height = & $GetSetting 'ui.windowHeight'

    $script:Shell.Nav.Add_SelectionChanged({
        $item = $script:Shell.Nav.SelectedItem
        if ($null -eq $item) { return }
        Show-PVShellPage -Key ([string]$item.Tag)
    })

    $window.FindName('ThemeButton').Add_Click({
        Set-PVShellTheme -Theme $(if ($script:Shell.Theme -eq 'Dark') { 'Light' } else { 'Dark' })
    })

    # Search: filters the credential pages as you type. Ctrl+F focuses it, Esc clears it.
    $search = $window.FindName('SearchBox')
    $script:Shell.Search = $search
    if ($Context) {
        $search.IsEnabled = $true
        $search.ToolTip = 'Search titles, usernames, websites, categories, tags and descriptions (Ctrl+F). Esc clears.'
        $search.Add_TextChanged({
            if ($script:Shell.PageKey -in 'AllCredentials', 'Favorites') {
                try { Update-PVVaultPage -Search $script:Shell.Search.Text } catch { Invoke-PVShellError $_ }
            }
        })
        $search.Add_KeyDown({
            param($sender, $e)
            if ($e.Key -eq [System.Windows.Input.Key]::Escape) { $script:Shell.Search.Clear(); $e.Handled = $true }
        })
    }

    $window.FindName('HelpButton').Add_Click({ Show-PVShortcutHelp })
    $window.FindName('AboutButton').Add_Click({ Show-PVAbout })
    $lockButton = $window.FindName('LockButton')
    $lockButton.IsEnabled = $true
    $lockButton.ToolTip = 'Lock the vault (Ctrl+L)'
    $lockButton.Add_Click({ Request-PVShellLock -Reason 'User' })

    # Keyboard shortcuts: Ctrl+1..8 switch pages, Ctrl+L locks.
    $window.Add_PreviewKeyDown({
        param($sender, $e)
        if ($e.Key -eq [System.Windows.Input.Key]::F1) { $e.Handled = $true; Show-PVShortcutHelp; return }
        if ([System.Windows.Input.Keyboard]::Modifiers -ne [System.Windows.Input.ModifierKeys]::Control) { return }
        $k = $e.Key
        if ($k -eq [System.Windows.Input.Key]::L) {
            $e.Handled = $true
            Request-PVShellLock -Reason 'User'
            return
        }
        if ($k -eq [System.Windows.Input.Key]::F -and $script:Shell.Search.IsEnabled) {
            $script:Shell.Search.Focus() | Out-Null; $script:Shell.Search.SelectAll(); $e.Handled = $true; return
        }
        if ($k -eq [System.Windows.Input.Key]::N -and $script:Shell.Context) {
            if ($script:Shell.PageKey -notin 'AllCredentials', 'Favorites') { $script:Shell.Nav.SelectedIndex = 1 }
            Invoke-PVVaultPageCommand -Command New; $e.Handled = $true; return
        }
        if ($k -eq [System.Windows.Input.Key]::D -and $script:Shell.PageKey -in 'AllCredentials', 'Favorites') {
            Invoke-PVVaultPageCommand -Command Duplicate; $e.Handled = $true; return
        }
        $index = switch ($e.Key.ToString()) {
            'D1' { 0 } 'D2' { 1 } 'D3' { 2 } 'D4' { 3 }
            'D5' { 4 } 'D6' { 5 } 'D7' { 6 } 'D8' { 7 }
            default { -1 }
        }
        if ($index -ge 0 -and $index -lt $script:Shell.Nav.Items.Count) {
            $script:Shell.Nav.SelectedIndex = $index
            $e.Handled = $true
        }
    })

    # The window handle exists from SourceInitialized: start auto-lock and capture protection then.
    $window.Add_SourceInitialized({
        $script:Shell.Hwnd = [System.Windows.Interop.WindowInteropHelper]::new($script:Shell.Window).Handle
        try { Set-PVShellSecurity } catch { Invoke-PVShellError $_ }
    })

    $window.Add_Closing({
        Stop-PVAutoLock
        Clear-PVClipboardIfOwned
        Close-PVShellPage
        $w = $script:Shell.Window
        if ($w.WindowState -eq [System.Windows.WindowState]::Normal) {
            # Clamp to the allowed range before saving.
            & $script:Shell.SetSetting 'ui.windowWidth'  ([int][Math]::Min([Math]::Max($w.ActualWidth, 1024), 7680))
            & $script:Shell.SetSetting 'ui.windowHeight' ([int][Math]::Min([Math]::Max($w.ActualHeight, 640), 4320))
        }
    })

    # Select the start page.
    $start = & $GetSetting 'ui.startPage'
    foreach ($item in $script:Shell.Nav.Items) {
        if ([string]$item.Tag -eq $start) { $script:Shell.Nav.SelectedItem = $item; break }
    }

    # Shown only when running from the source folder; release builds have no badge.
    $badge = $window.FindName('BuildBadge')
    $badge.Text = $BuildBadge
    if (-not $BuildBadge) { $badge.Visibility = 'Collapsed' }
    if ($StatusMessage) { $script:Shell.Status.Text = $StatusMessage }

    & $OnEvent 'ShellLoaded' @{ Theme = $script:Shell.Theme }
    Set-PVDialogOwner -Window $window
    try {
        $null = $window.ShowDialog()
        return [pscustomobject]@{ Result = $script:Shell.Result; Reason = $script:Shell.LockReason }
    }
    finally {
        Stop-PVAutoLock
        Clear-PVClipboardIfOwned
        Set-PVDialogOwner -Window $null
        $script:Shell = $null
    }
}

Export-ModuleMember -Function Show-PVShell, Import-PVXaml, Set-PVTheme, Show-PVDialog, Set-PVDialogOwner
