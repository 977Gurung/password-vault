#Requires -Version 7.6
<#
.SYNOPSIS
    Code-behind for the add / edit credential dialog.

.DESCRIPTION
    The password is read from the PasswordBox as a SecureString and passed to the service.
    When editing, the stored password has to be put into the PasswordBox, which takes a
    plain string (a WPF limitation). That string exists only while the dialog is open, and
    the security documentation describes it as best effort.
#>
Set-StrictMode -Version Latest

$script:Ed = $null

# Label hints per credential type: Username label, Password label, Website label, which parts to show.
$script:TypeHints = @{
    'Website'         = @('Username', 'Password', 'Website address', $true, $true, $true)
    'Email'           = @('Email address', 'Password', 'Webmail or server address', $true, $true, $true)
    'WindowsAccount'  = @('Username (e.g. .\admin or PC\user)', 'Password', 'Computer name', $true, $true, $true)
    'ActiveDirectory' = @('Account (e.g. DOMAIN\user or user@domain)', 'Password', 'Domain or domain controller', $true, $true, $true)
    'Vpn'             = @('Username', 'Password', 'VPN gateway', $true, $true, $true)
    'Database'        = @('Database user', 'Password', 'Server, instance or connection target', $true, $true, $true)
    'NetworkDevice'   = @('Username', 'Password', 'Device address (IP or hostname)', $true, $true, $true)
    'CloudService'    = @('Username or account ID', 'Password', 'Console address', $true, $true, $true)
    'Application'     = @('Username', 'Password', 'Application or server address', $true, $true, $true)
    'SecureNote'      = @('Username', 'Password', 'Website address', $false, $false, $false)
    'ApiKey'          = @('Key name or client ID', 'Key, token or secret', 'API endpoint', $true, $true, $true)
    'Custom'          = @('Username', 'Password', 'Address', $true, $true, $true)
}

function Get-PVEditorControl { param([string] $Name) return $script:Ed.Window.FindName($Name) }

function Set-PVEditorTypeHints {
    $item = (Get-PVEditorControl 'TypeBox').SelectedItem
    if ($null -eq $item) { return }
    $h = $script:TypeHints[$item.Value]
    (Get-PVEditorControl 'UsernameLabel').Text = $h[0]
    (Get-PVEditorControl 'PasswordLabel').Text = $h[1]
    (Get-PVEditorControl 'UrlLabel').Text = $h[2]
    foreach ($pair in @(@('UsernameLabel', 'UsernameBox', $h[3]), @('UrlLabel', 'UrlBox', $h[5]))) {
        $vis = if ($pair[2]) { 'Visible' } else { 'Collapsed' }
        (Get-PVEditorControl $pair[0]).Visibility = $vis
        (Get-PVEditorControl $pair[1]).Visibility = $vis
    }
    $pwVis = if ($h[4]) { 'Visible' } else { 'Collapsed' }
    (Get-PVEditorControl 'PasswordLabel').Visibility = $pwVis
    (Get-PVEditorControl 'PasswordInput').Parent.Visibility = $pwVis
    (Get-PVEditorControl 'CustomTypePanel').Visibility = $(if ($item.Value -eq 'Custom') { 'Visible' } else { 'Collapsed' })
}

function Set-PVEditorReveal {
    param([bool] $Reveal)
    $box = Get-PVEditorControl 'PasswordInput'
    $text = Get-PVEditorControl 'PasswordReveal'
    $script:Ed.Syncing = $true
    try {
        if ($Reveal) {
            $text.Text = $box.Password
            $box.Visibility = 'Collapsed'; $text.Visibility = 'Visible'
            (Get-PVEditorControl 'RevealGlyph').Text = [string][char]0xED1A
        }
        else {
            if ($text.Visibility -eq 'Visible') { $box.Password = $text.Text }
            $text.Clear()
            $text.Visibility = 'Collapsed'; $box.Visibility = 'Visible'
            (Get-PVEditorControl 'RevealGlyph').Text = [string][char]0xE7B3
        }
    }
    finally { $script:Ed.Syncing = $false }
    $script:Ed.Revealed = $Reveal
    if (-not $Reveal) { Update-PVEditorStrength }
}

function Save-PVEditor {
    $ed = $script:Ed
    $err = Get-PVEditorControl 'ErrorText'
    $err.Text = ''
    if ($ed.Revealed) { Set-PVEditorReveal -Reveal $false }

    $grid = Get-PVEditorControl 'FieldsGrid'
    $null = $grid.CommitEdit([System.Windows.Controls.DataGridEditingUnit]::Row, $true)
    $null = $grid.CommitEdit()

    $s = [PasswordVault.Core.CredentialSummary]::new()
    $type = (Get-PVEditorControl 'TypeBox').SelectedItem.Value
    $s.Type = $type
    $s.CustomTypeName = (Get-PVEditorControl 'CustomTypeBox').Text
    $s.Title = (Get-PVEditorControl 'TitleBox').Text
    $s.Username = (Get-PVEditorControl 'UsernameBox').Text
    $s.Url = (Get-PVEditorControl 'UrlBox').Text
    $s.Description = (Get-PVEditorControl 'DescriptionBox').Text
    $s.Favorite = [bool](Get-PVEditorControl 'FavoriteCheck').IsChecked
    foreach ($t in ((Get-PVEditorControl 'TagsBox').Text -split ',')) { $s.Tags.Add($t) }

    $protected = [System.Collections.Generic.List[PasswordVault.Core.CustomField]]::new()
    foreach ($f in $ed.Fields) {
        if ($null -eq $f -or ([string]::IsNullOrWhiteSpace($f.Name) -and [string]::IsNullOrEmpty($f.Value))) { continue }
        if ($f.IsProtected) { $protected.Add($f.Clone()) } else { $s.Fields.Add($f.Clone()) }
    }

    $cat = (Get-PVEditorControl 'CategoryBox').SelectedItem
    $catId = if ($cat) { [string]$cat.IdHex } else { '' }
    $notes = (Get-PVEditorControl 'NotesBox').Text

    $pw = (Get-PVEditorControl 'PasswordInput').SecurePassword
    try {
        if ($ed.IdHex) {
            Set-PVCredential -Context $ed.Context -IdHex $ed.IdHex -Summary $s -CategoryIdHex $catId -Password $pw -Notes $notes `
                -ProtectedFields $protected.ToArray() -PasswordChanged:$ed.PasswordChanged
            $ed.Result = $ed.IdHex
        }
        else {
            $ed.Result = New-PVCredential -Context $ed.Context -Summary $s -CategoryIdHex $catId -Password $pw -Notes $notes `
                -ProtectedFields $protected.ToArray()
        }
        $ed.Window.Close()
    }
    catch {
        $e = $_.Exception
        while ($e.InnerException -and $e.Message -notmatch '^PV-') { $e = $e.InnerException }
        $err.Text = if ($e.Message -match '^PV-[A-Z]+-\d{3}: (.*)$') { $Matches[1] } else { 'The credential could not be saved. Details are in the application log.' }
        if ($ed.OnError) { try { & $ed.OnError $_ } catch { } }
    }
    finally { $pw.Dispose() }
}

function Update-PVEditorStrength {
    $ed = $script:Ed
    $box = Get-PVEditorControl 'PasswordInput'
    $label = Get-PVEditorControl 'PasswordStrengthText'
    if ($ed.Revealed) { return }   # the visible box is synced back into the PasswordBox when hidden
    if ($box.SecurePassword.Length -eq 0) { $label.Text = ''; return }
    $pw = $box.SecurePassword
    try { $st = [PasswordVault.Core.PasswordPolicy]::Evaluate($pw) }
    finally { $pw.Dispose() }
    $word = switch ($st.Score) { 0 { 'Very weak' } 1 { 'Weak' } 2 { 'Fair' } 3 { 'Strong' } default { 'Very strong' } }
    $label.Text = '{0}: {1} characters, about {2:N0} bits.' -f $word, $st.Length, $st.EstimatedBits
}

function Invoke-PVEditorGenerate {
    $ed = $script:Ed
    $box = Get-PVEditorControl 'PasswordInput'
    if ($box.SecurePassword.Length -gt 0 -and $ed.IdHex) {
        if ((Show-PVDialog -Heading 'Replace the current password?' -Message 'A new random password replaces it. The old one is lost when you save.' `
                -Kind Question -Buttons YesNo -YesText 'Replace' -Owner $ed.Window) -ne 'Yes') { return }
    }
    $o = [PasswordVault.Core.GeneratorOptions]::new()
    $o.Length = 20
    $value = ([PasswordVault.Core.PasswordGenerator]::Generate($o))[0].Value
    if ($ed.Revealed) { Set-PVEditorReveal -Reveal $false }
    $box.Password = $value
    $ed.PasswordChanged = $true
    Set-PVEditorReveal -Reveal $true    # show it so the user can see what was generated
}

function Show-PVCredentialEditor {
    <#
    .SYNOPSIS Shows the editor modally. Returns the credential ID (hex) when saved, $null when cancelled.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $UiDirectory,
        [Parameter(Mandatory)] $Context,
        $Owner,
        [string] $IdHex = '',
        [string] $Theme = 'Dark',
        [scriptblock] $OnError
    )

    $window = Import-PVXaml -Path (Join-Path $UiDirectory 'CredentialEditor.xaml')
    Set-PVTheme -Window $window -Theme $Theme -ThemeDirectory (Join-Path $UiDirectory 'Themes')
    if ($Owner) { $window.Owner = $Owner }

    $fields = [System.Collections.ObjectModel.ObservableCollection[PasswordVault.Core.CustomField]]::new()
    $script:Ed = @{
        Window = $window; Context = $Context; IdHex = $IdHex; Fields = $fields; OnError = $OnError
        Result = $null; Revealed = $false; Syncing = $false; PasswordChanged = $false
    }

    $types = @(Get-PVCredentialTypeLabels)
    $typeBox = Get-PVEditorControl 'TypeBox'
    $typeBox.ItemsSource = $types
    $cats = @([pscustomobject]@{ IdHex = ''; Name = '(none)' }) +
            @(Get-PVCategoryList -Context $Context | Where-Object { -not $_.Damaged } | ForEach-Object { [pscustomobject]@{ IdHex = $_.IdHex; Name = $_.Name } })
    $catBox = Get-PVEditorControl 'CategoryBox'
    $catBox.ItemsSource = $cats
    (Get-PVEditorControl 'FieldsGrid').ItemsSource = $fields

    if ($IdHex) {
        $window.Title = 'Edit credential'
        (Get-PVEditorControl 'HeaderText').Text = 'Edit credential'
        $loaded = Get-PVCredentialSummary -Context $Context -IdHex $IdHex
        $s = $loaded.Summary
        $typeBox.SelectedItem = ($types | Where-Object Value -eq $s.Type.ToString() | Select-Object -First 1)
        $catBox.SelectedItem = ($cats | Where-Object IdHex -eq $loaded.CategoryIdHex | Select-Object -First 1)
        (Get-PVEditorControl 'CustomTypeBox').Text = $s.CustomTypeName
        (Get-PVEditorControl 'TitleBox').Text = $s.Title
        (Get-PVEditorControl 'UsernameBox').Text = $s.Username
        (Get-PVEditorControl 'UrlBox').Text = $s.Url
        (Get-PVEditorControl 'DescriptionBox').Text = $s.Description
        (Get-PVEditorControl 'TagsBox').Text = ($s.Tags -join ', ')
        (Get-PVEditorControl 'FavoriteCheck').IsChecked = $s.Favorite
        foreach ($f in $s.Fields) { $fields.Add($f.Clone()) }

        $secret = Get-PVCredentialSecret -Context $Context -IdHex $IdHex
        try {
            # WPF PasswordBox has no SecureString setter: this is the one unavoidable string.
            (Get-PVEditorControl 'PasswordInput').Password = [PasswordVault.Core.SecretText]::Reveal($secret.Password)
            (Get-PVEditorControl 'NotesBox').Text = $secret.Notes
            foreach ($f in $secret.Fields) { $fields.Add($f.Clone()) }
        }
        finally { $secret.Dispose() }
    }
    else {
        $typeBox.SelectedIndex = 0
        $catBox.SelectedIndex = 0
    }
    Set-PVEditorTypeHints
    Update-PVEditorStrength

    $typeBox.Add_SelectionChanged({ Set-PVEditorTypeHints })
    (Get-PVEditorControl 'PasswordInput').Add_PasswordChanged({
        if (-not $script:Ed.Syncing) { $script:Ed.PasswordChanged = $true }
        Update-PVEditorStrength
    })
    (Get-PVEditorControl 'GenerateButton').Add_Click({ Invoke-PVEditorGenerate })
    $window.Add_PreviewKeyDown({
        param($sender, $e)
        if ($e.Key -eq [System.Windows.Input.Key]::G -and [System.Windows.Input.Keyboard]::Modifiers -eq [System.Windows.Input.ModifierKeys]::Control) {
            Invoke-PVEditorGenerate; $e.Handled = $true
        }
    })
    (Get-PVEditorControl 'PasswordReveal').Add_TextChanged({ if (-not $script:Ed.Syncing) { $script:Ed.PasswordChanged = $true } })
    (Get-PVEditorControl 'RevealButton').Add_Click({ Set-PVEditorReveal -Reveal (-not $script:Ed.Revealed) })
    (Get-PVEditorControl 'SaveButton').Add_Click({ Save-PVEditor })
    $window.Add_ContentRendered({ (Get-PVEditorControl 'TitleBox').Focus() | Out-Null })
    $window.Add_Closed({
        $w = $script:Ed.Window
        $w.FindName('PasswordInput').Clear()
        $w.FindName('PasswordReveal').Clear()
        $w.FindName('NotesBox').Clear()
        $w.FindName('FieldsGrid').ItemsSource = $null
        $script:Ed.Fields.Clear()
    })

    try {
        $null = $window.ShowDialog()
        return $script:Ed.Result
    }
    finally { $script:Ed = $null }
}

Export-ModuleMember -Function Show-PVCredentialEditor
