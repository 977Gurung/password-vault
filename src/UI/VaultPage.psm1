#Requires -Version 7.6
<#
.SYNOPSIS
    Code-behind for the All Credentials and Favorites pages: list, filter, sort, details
    pane with timed reveal, and actions (new, edit, favourite, duplicate, delete).

.DESCRIPTION
    UI layer: calls the CredentialManager service functions only. Revealed values are
    cleared when the timer ends, the selection changes, or the page closes.
#>
Set-StrictMode -Version Latest

$script:VP = $null
$script:RevealSeconds = 15
$script:Mask = [string]([char]0x2022) * 10

function Get-PVVaultPageControl { param([string] $Name) return $script:VP.Root.FindName($Name) }

function Hide-PVRevealedValues {
    if ($null -eq $script:VP) { return }
    if ($script:VP.RevealTimer) { $script:VP.RevealTimer.Stop() }
    (Get-PVVaultPageControl 'DetailPassword').Text = $script:Mask
    (Get-PVVaultPageControl 'RevealPasswordGlyph').Text = [string][char]0xE7B3
    $notes = Get-PVVaultPageControl 'DetailNotes'
    $notes.Text = ''
    $notes.Visibility = 'Collapsed'
    (Get-PVVaultPageControl 'ShowNotesButton').Content = 'Show notes and protected fields'
    $script:VP.Revealed = $false
}

function Show-PVVaultError {
    param($ErrorRecord)
    $e = $ErrorRecord.Exception
    while ($e.InnerException -and $e.Message -notmatch '^PV-') { $e = $e.InnerException }
    $text = if ($e.Message -match '^PV-') { $e.Message } else { 'Something went wrong. The details have been written to the application log.' }
    if ($script:VP -and $script:VP.OnError) { try { & $script:VP.OnError $ErrorRecord } catch { } }
    $null = Show-PVDialog -Heading "Something didn't work" -Message $text -Kind Warning -Owner $(if ($script:VP) { $script:VP.Owner })
}

function Get-PVSelectedIdHex {
    $item = (Get-PVVaultPageControl 'CredentialList').SelectedItem
    if ($null -eq $item -or $item.Damaged) { return $null }
    return $item.IdHex
}

function Update-PVVaultPage {
    <#
    .SYNOPSIS Re-reads the list from the cache with the current search, filter and sort. Keeps the selection if possible.
    #>
    [CmdletBinding()]
    param([string] $Search, [string] $SelectIdHex)
    $vp = $script:VP
    if ($null -eq $vp) { return }
    if ($PSBoundParameters.ContainsKey('Search')) { $vp.Search = $Search }

    $list = Get-PVVaultPageControl 'CredentialList'
    $keep = if ($SelectIdHex) { $SelectIdHex } elseif ($list.SelectedItem) { $list.SelectedItem.IdHex } else { '' }

    $cat = (Get-PVVaultPageControl 'CategoryFilter').SelectedItem
    $catId = if ($cat) { [string]$cat.IdHex } else { '' }
    $sortModified = (Get-PVVaultPageControl 'SortBox').SelectedIndex -eq 1

    # @(...): PowerShell returns nothing for an empty list and a bare object for one item.
    $items = @(Get-PVCredentialList -Context $vp.Context -Search $vp.Search -CategoryIdHex $catId `
        -FavoritesOnly:($vp.Mode -eq 'Favorites') -SortBy $(if ($sortModified) { 'Modified' } else { 'Title' }) -Descending:$sortModified)
    $list.ItemsSource = $items

    $empty = Get-PVVaultPageControl 'EmptyText'
    if ($items.Count -eq 0) {
        $empty.Text = if ($vp.Search -or $catId) { 'No credentials match the search or filter.' }
                      elseif ($vp.Mode -eq 'Favorites') { 'No favourites yet. Open a credential and choose Favourite.' }
                      else { 'Your vault is empty. Choose New (Ctrl+N) to add your first credential.' }
        $empty.Visibility = 'Visible'
    }
    else { $empty.Visibility = 'Collapsed' }

    $match = $items | Where-Object IdHex -eq $keep | Select-Object -First 1
    $list.SelectedItem = $match
    if ($null -eq $match) { Show-PVCredentialDetails -View $null }
    if ($vp.OnChanged) { & $vp.OnChanged }
}

function Show-PVCredentialDetails {
    param($View)
    Hide-PVRevealedValues
    $panel = Get-PVVaultPageControl 'DetailsPanel'
    $none = Get-PVVaultPageControl 'NoSelectionText'
    if ($null -eq $View) {
        $panel.Visibility = 'Collapsed'; $none.Visibility = 'Visible'
        $none.Text = 'Select a credential to see its details.'
        return
    }
    if ($View.Damaged) {
        $panel.Visibility = 'Collapsed'; $none.Visibility = 'Visible'
        $none.Text = 'This entry failed its integrity check and cannot be shown. Restore it from a backup, or delete it.'
        return
    }
    $panel.Visibility = 'Visible'; $none.Visibility = 'Collapsed'

    $s = (Get-PVCredentialSummary -Context $script:VP.Context -IdHex $View.IdHex).Summary
    (Get-PVVaultPageControl 'DetailTitle').Text = $s.Title
    (Get-PVVaultPageControl 'DetailType').Text = $View.TypeLabel
    (Get-PVVaultPageControl 'DetailUsername').Text = $(if ($s.Username) { $s.Username } else { '-' })
    # A safe http(s) address becomes a link; anything else stays plain text and is never opened.
    $webUri = ConvertTo-PVWebUri $s.Url
    $script:VP.DetailUrl = if ($webUri) { $webUri.AbsoluteUri } else { '' }
    (Get-PVVaultPageControl 'DetailUrl').Text = $(if ($s.Url) { $s.Url } else { '-' })
    (Get-PVVaultPageControl 'DetailUrl').Visibility = $(if ($webUri) { 'Collapsed' } else { 'Visible' })
    (Get-PVVaultPageControl 'DetailUrlLinkBlock').Visibility = $(if ($webUri) { 'Visible' } else { 'Collapsed' })
    (Get-PVVaultPageControl 'DetailUrlLinkText').Text = $(if ($webUri) { $s.Url } else { '' })
    (Get-PVVaultPageControl 'DetailUrlLink').ToolTip = $(if ($webUri) { "Open $($webUri.AbsoluteUri) in your browser" } else { $null })
    (Get-PVVaultPageControl 'DetailCategory').Text = $(if ($View.Category) { $View.Category } else { 'None' })
    (Get-PVVaultPageControl 'DetailTags').Text = $(if ($View.Tags) { $View.Tags } else { '-' })
    (Get-PVVaultPageControl 'DetailDescription').Text = $(if ($s.Description) { $s.Description } else { '-' })

    $fieldsText = ($s.Fields | ForEach-Object { "$($_.Name): $($_.Value)" }) -join "`n"
    (Get-PVVaultPageControl 'DetailFieldsLabel').Visibility = $(if ($fieldsText) { 'Visible' } else { 'Collapsed' })
    (Get-PVVaultPageControl 'DetailFields').Text = $fieldsText

    (Get-PVVaultPageControl 'FavoriteGlyph').Text = [string][char]$(if ($s.Favorite) { 0xE735 } else { 0xE734 })
    (Get-PVVaultPageControl 'FavoriteLabel').Text = $(if ($s.Favorite) { 'Unfavourite' } else { 'Favourite' })

    $fmt = { param($d) $d.ToLocalTime().ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture) }
    (Get-PVVaultPageControl 'DetailDates').Text = "Created $(& $fmt $s.CreatedUtc)  ·  Modified $(& $fmt $s.ModifiedUtc)`nPassword last changed $(& $fmt $s.PasswordChangedUtc)"
}

function Start-PVRevealTimer {
    $vp = $script:VP
    if ($null -eq $vp.RevealTimer) {
        $vp.RevealTimer = [System.Windows.Threading.DispatcherTimer]::new()
        $vp.RevealTimer.Interval = [TimeSpan]::FromSeconds($script:RevealSeconds)
        $vp.RevealTimer.Add_Tick({ Hide-PVRevealedValues })
    }
    $vp.RevealTimer.Stop()
    $vp.RevealTimer.Start()
    $vp.Revealed = $true
}

function Invoke-PVRevealPassword {
    $id = Get-PVSelectedIdHex
    if (-not $id) { return }
    if ($script:VP.Revealed -and (Get-PVVaultPageControl 'DetailPassword').Text -ne $script:Mask) { Hide-PVRevealedValues; return }
    $secret = Get-PVCredentialSecret -Context $script:VP.Context -IdHex $id
    try {
        $text = if ($secret.HasPassword) { [PasswordVault.Core.SecretText]::Reveal($secret.Password) } else { '(no password)' }
        (Get-PVVaultPageControl 'DetailPassword').Text = $text
        (Get-PVVaultPageControl 'RevealPasswordGlyph').Text = [string][char]0xED1A
    }
    finally { $secret.Dispose() }
    Start-PVRevealTimer
}

function Invoke-PVShowNotes {
    $id = Get-PVSelectedIdHex
    if (-not $id) { return }
    $notes = Get-PVVaultPageControl 'DetailNotes'
    if ($notes.Visibility -eq 'Visible') { Hide-PVRevealedValues; return }
    $secret = Get-PVCredentialSecret -Context $script:VP.Context -IdHex $id
    try {
        $lines = [System.Collections.Generic.List[string]]::new()
        $lines.Add($(if ($secret.Notes) { $secret.Notes } else { '(no notes)' }))
        foreach ($f in $secret.Fields) { $lines.Add("$($f.Name): $($f.Value)") }
        $notes.Text = $lines -join "`n"
    }
    finally { $secret.Dispose() }
    $notes.Visibility = 'Visible'
    (Get-PVVaultPageControl 'ShowNotesButton').Content = 'Hide notes and protected fields'
    Start-PVRevealTimer
}

function Invoke-PVNewCredential {
    try {
        $newId = Show-PVCredentialEditor -UiDirectory $script:VP.UiDirectory -Owner $script:VP.Owner -Context $script:VP.Context -Theme $script:VP.Theme -OnError $script:VP.OnError
        if ($newId) { Update-PVVaultPage -SelectIdHex $newId }
    }
    catch { Show-PVVaultError $_ }
}

function Invoke-PVEditCredential {
    $id = Get-PVSelectedIdHex
    if (-not $id) { return }
    try {
        $saved = Show-PVCredentialEditor -UiDirectory $script:VP.UiDirectory -Owner $script:VP.Owner -Context $script:VP.Context -Theme $script:VP.Theme -IdHex $id -OnError $script:VP.OnError
        if ($saved) { Update-PVVaultPage -SelectIdHex $id; Show-PVCredentialDetails -View (Get-PVVaultPageControl 'CredentialList').SelectedItem }
    }
    catch { Show-PVVaultError $_ }
}

function Invoke-PVDuplicateCredential {
    $id = Get-PVSelectedIdHex
    if (-not $id) { return }
    try { Update-PVVaultPage -SelectIdHex (Copy-PVCredential -Context $script:VP.Context -IdHex $id) }
    catch { Show-PVVaultError $_ }
}

function Invoke-PVToggleFavorite {
    $item = (Get-PVVaultPageControl 'CredentialList').SelectedItem
    if ($null -eq $item -or $item.Damaged) { return }
    try {
        Set-PVCredentialFavorite -Context $script:VP.Context -IdHex $item.IdHex -Favorite (-not $item.Favorite)
        Update-PVVaultPage -SelectIdHex $item.IdHex
        $sel = (Get-PVVaultPageControl 'CredentialList').SelectedItem
        if ($sel) { Show-PVCredentialDetails -View $sel }
    }
    catch { Show-PVVaultError $_ }
}

function Invoke-PVDeleteCredential {
    $item = (Get-PVVaultPageControl 'CredentialList').SelectedItem
    if ($null -eq $item) { return }
    $name = if ($item.Damaged) { 'this damaged entry' } else { "`"$($item.Title)`"" }
    $answer = Show-PVDialog -Heading "Delete $($name)?" -Message "This can't be undone, except by restoring a backup." `
        -Kind Warning -Buttons YesNo -YesText 'Delete' -Destructive -Owner $script:VP.Owner
    if ($answer -ne 'Yes') { return }
    try {
        Remove-PVCredential -Context $script:VP.Context -IdHex $item.IdHex -Confirm:$false
        Update-PVVaultPage
    }
    catch { Show-PVVaultError $_ }
}

function Update-PVCategoryFilter {
    $box = Get-PVVaultPageControl 'CategoryFilter'
    $current = if ($box.SelectedItem) { [string]$box.SelectedItem.IdHex } else { '' }
    $items = @([pscustomobject]@{ IdHex = ''; Name = 'All categories' }) +
             @(Get-PVCategoryList -Context $script:VP.Context | Where-Object { -not $_.Damaged } | ForEach-Object { [pscustomobject]@{ IdHex = $_.IdHex; Name = $_.Name } })
    $script:VP.Loading = $true
    $box.ItemsSource = $items
    $box.SelectedItem = ($items | Where-Object IdHex -eq $current | Select-Object -First 1)
    if ($null -eq $box.SelectedItem) { $box.SelectedIndex = 0 }
    $script:VP.Loading = $false
}

function Invoke-PVCopyField {
    <# .SYNOPSIS Copies the selected credential's username or password through the secure clipboard manager. #>
    param([ValidateSet('Username', 'Password')][string] $Field)
    $vp = $script:VP
    $id = Get-PVSelectedIdHex
    if ($null -eq $vp -or $null -eq $id) { return }
    $policy = Get-PVClipboardPolicy -Context $vp.Context
    if (-not $policy.Enabled) { return }
    if ($Field -eq 'Username') {
        $user = (Get-PVCredentialSummary -Context $vp.Context -IdHex $id).Summary.Username
        if ([string]::IsNullOrEmpty($user)) { return }
        Set-PVClipboardText -Text $user -ClearAfterSeconds $policy.Seconds -Label 'Username' -OnTick $vp.OnClipboard
        return
    }
    $secret = Get-PVCredentialSecret -Context $vp.Context -IdHex $id
    try {
        if (-not $secret.HasPassword) { return }
        # The clipboard API takes a string: this copy exists only for the duration of the call.
        Set-PVClipboardText -Text ([PasswordVault.Core.SecretText]::Reveal($secret.Password)) -ClearAfterSeconds $policy.Seconds -Label 'Password' -OnTick $vp.OnClipboard
    }
    finally { $secret.Dispose() }
}

function Update-PVCopyButtons {
    param($View)
    $vp = $script:VP
    $policy = Get-PVClipboardPolicy -Context $vp.Context
    $ok = $policy.Enabled -and $null -ne $View -and -not $View.Damaged
    (Get-PVVaultPageControl 'CopyUsernameButton').IsEnabled = $ok -and -not [string]::IsNullOrEmpty([string]$View.Username)
    (Get-PVVaultPageControl 'CopyPasswordButton').IsEnabled = $ok
    (Get-PVVaultPageControl 'CopyHint').Text = if ($policy.Enabled) { "The clipboard is cleared after $($policy.Seconds) seconds, and when the vault locks." }
                                               else { 'Copying is turned off in Settings.' }
}

function New-PVVaultPage {
    <#
    .SYNOPSIS Builds the page. Mode 'All' or 'Favorites'.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $UiDirectory,
        [Parameter(Mandatory)] $Context,
        [Parameter(Mandatory)] $Owner,
        [ValidateSet('All', 'Favorites')][string] $Mode = 'All',
        [string] $Search = '',
        [string] $Theme = 'Dark',
        [scriptblock] $OnChanged,
        [scriptblock] $OnClipboard,
        [scriptblock] $OnError
    )

    Hide-PVRevealedValues
    $root = Import-PVXaml -Path (Join-Path $UiDirectory 'VaultPage.xaml')
    $script:VP = @{
        Root = $root; Context = $Context; Owner = $Owner; Mode = $Mode; Search = $Search; Theme = $Theme
        UiDirectory = $UiDirectory; OnChanged = $OnChanged; OnClipboard = $OnClipboard; OnError = $OnError
        RevealTimer = $null; Revealed = $false; Loading = $false; DetailUrl = ''
    }
    (Get-PVVaultPageControl 'PageTitle').Text = $(if ($Mode -eq 'Favorites') { 'Favorites' } else { 'All Credentials' })

    $sort = Get-PVVaultPageControl 'SortBox'
    $sort.ItemsSource = @('Title (A to Z)', 'Recently modified')
    $sort.SelectedIndex = 0
    Update-PVCategoryFilter

    (Get-PVVaultPageControl 'CategoryFilter').Add_SelectionChanged({ if (-not $script:VP.Loading) { Update-PVVaultPage } })
    $sort.Add_SelectionChanged({ if (-not $script:VP.Loading) { Update-PVVaultPage } })

    $list = Get-PVVaultPageControl 'CredentialList'
    $list.Add_SelectionChanged({
        try {
            $view = (Get-PVVaultPageControl 'CredentialList').SelectedItem
            Show-PVCredentialDetails -View $view
            Update-PVCopyButtons -View $view
        }
        catch { Show-PVVaultError $_ }
    })
    $list.Add_MouseDoubleClick({ Invoke-PVEditCredential })
    $list.Add_KeyDown({
        param($sender, $e)
        # Compare enum values: Key.Enter and Key.Return are the same value, so a name compare is unreliable.
        $ctrl = [System.Windows.Input.Keyboard]::Modifiers -eq [System.Windows.Input.ModifierKeys]::Control
        if ($ctrl -and $e.Key -eq [System.Windows.Input.Key]::C) { try { Invoke-PVCopyField -Field Password } catch { Show-PVVaultError $_ }; $e.Handled = $true }
        elseif ($ctrl -and $e.Key -eq [System.Windows.Input.Key]::B) { try { Invoke-PVCopyField -Field Username } catch { Show-PVVaultError $_ }; $e.Handled = $true }
        elseif ($e.Key -eq [System.Windows.Input.Key]::Enter) { Invoke-PVEditCredential; $e.Handled = $true }
        elseif ($e.Key -eq [System.Windows.Input.Key]::Delete) { Invoke-PVDeleteCredential; $e.Handled = $true }
    })

    (Get-PVVaultPageControl 'NewButton').Add_Click({ Invoke-PVNewCredential })
    (Get-PVVaultPageControl 'EditButton').Add_Click({ Invoke-PVEditCredential })
    (Get-PVVaultPageControl 'DuplicateButton').Add_Click({ Invoke-PVDuplicateCredential })
    (Get-PVVaultPageControl 'DeleteButton').Add_Click({ Invoke-PVDeleteCredential })
    (Get-PVVaultPageControl 'FavoriteButton').Add_Click({ Invoke-PVToggleFavorite })
    (Get-PVVaultPageControl 'RevealPasswordButton').Add_Click({
        try { Invoke-PVRevealPassword } catch { Show-PVVaultError $_ }
    })
    (Get-PVVaultPageControl 'ShowNotesButton').Add_Click({
        try { Invoke-PVShowNotes } catch { Show-PVVaultError $_ }
    })
    (Get-PVVaultPageControl 'DetailUrlLink').Add_Click({
        try {
            if ($script:VP -and $script:VP.DetailUrl) { $null = Open-PVWebLink $script:VP.DetailUrl }
        }
        catch { Show-PVVaultError $_ }
    })
    (Get-PVVaultPageControl 'CopyUsernameButton').Add_Click({ try { Invoke-PVCopyField -Field Username } catch { Show-PVVaultError $_ } })
    (Get-PVVaultPageControl 'CopyPasswordButton').Add_Click({ try { Invoke-PVCopyField -Field Password } catch { Show-PVVaultError $_ } })
    $root.Add_Unloaded({ Hide-PVRevealedValues })

    Update-PVVaultPage
    return $root
}

function Invoke-PVVaultPageCommand {
    <# .SYNOPSIS Keyboard commands forwarded by the shell: New, Duplicate, FocusList. #>
    [CmdletBinding()]
    param([ValidateSet('New', 'Duplicate')][string] $Command)
    if ($null -eq $script:VP) { return }
    switch ($Command) {
        'New'       { Invoke-PVNewCredential }
        'Duplicate' { Invoke-PVDuplicateCredential }
    }
}

function Close-PVVaultPage {
    <# .SYNOPSIS Clears revealed values and releases the page state (on navigation or lock). #>
    [CmdletBinding()]
    param()
    if ($null -eq $script:VP) { return }
    Hide-PVRevealedValues
    $script:VP.Root.FindName('CredentialList').ItemsSource = $null
    $script:VP = $null
}

Export-ModuleMember -Function New-PVVaultPage, Update-PVVaultPage, Invoke-PVVaultPageCommand, Close-PVVaultPage
