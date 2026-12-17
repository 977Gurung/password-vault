#Requires -Version 7.6
<#
.SYNOPSIS Code-behind for the Password Generator page.
.DESCRIPTION
    Generated values exist only in this page's list until it closes (navigation or lock),
    when the list is emptied. They are copied through the secure clipboard manager.
#>
Set-StrictMode -Version Latest

$script:GP = $null
$script:Separators = @(
    [pscustomobject]@{ Label = 'Hyphen  ( - )'; Value = '-' }
    [pscustomobject]@{ Label = 'Space'; Value = ' ' }
    [pscustomobject]@{ Label = 'Full stop  ( . )'; Value = '.' }
    [pscustomobject]@{ Label = 'Underscore  ( _ )'; Value = '_' }
    [pscustomobject]@{ Label = 'None'; Value = '' }
)

function Get-PVGeneratorControl { param([string] $Name) return $script:GP.Root.FindName($Name) }

function ConvertTo-PVGeneratorRow {
    param([PasswordVault.Core.GeneratedPassword] $Item)
    return [pscustomobject]@{
        Value         = $Item.Value
        StrengthLabel = $Item.StrengthLabel
        Bits          = [int][Math]::Floor($Item.EntropyBits)
        Composition   = '{0} / {1} / {2} / {3}' -f $Item.Uppercase, $Item.Lowercase, $Item.Digits, $Item.Symbols
    }
}

function Get-PVGeneratorErrorText {
    param($ErrorRecord)
    $e = $ErrorRecord.Exception
    while ($e.InnerException -and $e.Message -notmatch '^PV-') { $e = $e.InnerException }
    if ($e.Message -match '^PV-[A-Z]+-\d{3}: (.*)$') { return $Matches[1] }
    if ($script:GP -and $script:GP.OnError) { try { & $script:GP.OnError $ErrorRecord } catch { } }
    return 'Generation failed. Details are in the application log.'
}

function Invoke-PVGenerate {
    $gp = $script:GP
    if ($null -eq $gp -or $gp.Loading) { return }
    (Get-PVGeneratorControl 'GenError').Text = ''
    $count = [int](Get-PVGeneratorControl 'CountBox').SelectedItem
    $rows = [System.Collections.Generic.List[object]]::new()
    try {
        if ((Get-PVGeneratorControl 'ModePassphrase').IsChecked) {
            $o = [PasswordVault.Core.PassphraseOptions]::new()
            $o.Words = [int](Get-PVGeneratorControl 'WordsSlider').Value
            $sep = (Get-PVGeneratorControl 'SeparatorBox').SelectedItem
            $o.Separator = if ($sep) { $sep.Value } else { '-' }
            $o.Capitalize = [bool](Get-PVGeneratorControl 'CapitalizeCheck').IsChecked
            $o.IncludeNumber = [bool](Get-PVGeneratorControl 'NumberCheck').IsChecked
            for ($i = 0; $i -lt $count; $i++) { $rows.Add((ConvertTo-PVGeneratorRow ([PasswordVault.Core.PasswordGenerator]::Passphrase($o)))) }
        }
        else {
            $o = [PasswordVault.Core.GeneratorOptions]::new()
            $o.Length = [int](Get-PVGeneratorControl 'LengthSlider').Value
            $o.Uppercase = [bool](Get-PVGeneratorControl 'UpperCheck').IsChecked
            $o.Lowercase = [bool](Get-PVGeneratorControl 'LowerCheck').IsChecked
            $o.Digits = [bool](Get-PVGeneratorControl 'DigitCheck').IsChecked
            $o.Symbols = [bool](Get-PVGeneratorControl 'SymbolCheck').IsChecked
            $o.ExcludeAmbiguous = [bool](Get-PVGeneratorControl 'AmbiguousCheck').IsChecked
            $o.CustomCharacters = [string](Get-PVGeneratorControl 'CustomBox').Text
            $o.Count = $count
            foreach ($p in [PasswordVault.Core.PasswordGenerator]::Generate($o)) { $rows.Add((ConvertTo-PVGeneratorRow $p)) }
        }
    }
    catch {
        (Get-PVGeneratorControl 'GenError').Text = Get-PVGeneratorErrorText $_
        return
    }
    $list = Get-PVGeneratorControl 'ResultList'
    $list.ItemsSource = $rows.ToArray()
    $list.SelectedIndex = 0
}

function Invoke-PVGeneratorCopy {
    $item = (Get-PVGeneratorControl 'ResultList').SelectedItem
    if ($null -eq $item) { return }
    $sec = Get-PVClipboardPolicy -Context $script:GP.Context
    if (-not $sec.Enabled) { return }
    Set-PVClipboardText -Text $item.Value -ClearAfterSeconds $sec.Seconds -Label 'Generated password' -OnTick $script:GP.OnClipboard
}

function New-PVGeneratorPage {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $UiDirectory,
        [Parameter(Mandatory)] $Context,
        [scriptblock] $OnClipboard,
        [scriptblock] $OnError
    )
    $root = Import-PVXaml -Path (Join-Path $UiDirectory 'GeneratorPage.xaml')
    $script:GP = @{ Root = $root; Context = $Context; OnClipboard = $OnClipboard; OnError = $OnError; Loading = $true }

    $sep = Get-PVGeneratorControl 'SeparatorBox'
    $sep.ItemsSource = $script:Separators
    $sep.DisplayMemberPath = 'Label'
    $sep.SelectedIndex = 0
    $countBox = Get-PVGeneratorControl 'CountBox'
    $countBox.ItemsSource = @(1, 5, 10, 20)
    $countBox.SelectedIndex = 1

    $policy = Get-PVClipboardPolicy -Context $Context
    $copy = Get-PVGeneratorControl 'CopyButton'
    (Get-PVGeneratorControl 'CopyHint').Text = if ($policy.Enabled) { "The clipboard is cleared after $($policy.Seconds) seconds." }
                                               else { 'Copying is turned off in Settings.' }

    $regen = { Invoke-PVGenerate }
    (Get-PVGeneratorControl 'GenerateButton').Add_Click($regen)
    foreach ($n in 'UpperCheck', 'LowerCheck', 'DigitCheck', 'SymbolCheck', 'AmbiguousCheck', 'CapitalizeCheck', 'NumberCheck') {
        $c = Get-PVGeneratorControl $n
        $c.Add_Checked($regen); $c.Add_Unchecked($regen)
    }
    (Get-PVGeneratorControl 'LengthSlider').Add_ValueChanged({
        (Get-PVGeneratorControl 'LengthLabel').Text = 'Length: {0}' -f [int](Get-PVGeneratorControl 'LengthSlider').Value
        Invoke-PVGenerate
    })
    (Get-PVGeneratorControl 'WordsSlider').Add_ValueChanged({
        (Get-PVGeneratorControl 'WordsLabel').Text = 'Words: {0}' -f [int](Get-PVGeneratorControl 'WordsSlider').Value
        Invoke-PVGenerate
    })
    (Get-PVGeneratorControl 'CustomBox').Add_LostFocus($regen)
    $sep.Add_SelectionChanged($regen)
    $countBox.Add_SelectionChanged($regen)
    $mode = {
        $phrase = [bool](Get-PVGeneratorControl 'ModePassphrase').IsChecked
        (Get-PVGeneratorControl 'PasswordOptions').Visibility = if ($phrase) { 'Collapsed' } else { 'Visible' }
        (Get-PVGeneratorControl 'PassphraseOptions').Visibility = if ($phrase) { 'Visible' } else { 'Collapsed' }
        Invoke-PVGenerate
    }
    (Get-PVGeneratorControl 'ModePassword').Add_Checked($mode)
    (Get-PVGeneratorControl 'ModePassphrase').Add_Checked($mode)

    $list = Get-PVGeneratorControl 'ResultList'
    $list.Add_SelectionChanged({
        $p = Get-PVClipboardPolicy -Context $script:GP.Context
        (Get-PVGeneratorControl 'CopyButton').IsEnabled = $p.Enabled -and $null -ne (Get-PVGeneratorControl 'ResultList').SelectedItem
    })
    $list.Add_MouseDoubleClick({ Invoke-PVGeneratorCopy })
    $copy.Add_Click({ Invoke-PVGeneratorCopy })
    $root.Add_PreviewKeyDown({
        param($sender, $e)
        if ($e.Key -eq [System.Windows.Input.Key]::F5) { Invoke-PVGenerate; $e.Handled = $true }
        elseif ($e.Key -eq [System.Windows.Input.Key]::C -and [System.Windows.Input.Keyboard]::Modifiers -eq [System.Windows.Input.ModifierKeys]::Control) {
            Invoke-PVGeneratorCopy; $e.Handled = $true
        }
    })

    $script:GP.Loading = $false
    Invoke-PVGenerate
    return $root
}

function Close-PVGeneratorPage {
    <# .SYNOPSIS Drops generated values (on navigation or lock). #>
    [CmdletBinding()]
    param()
    if ($null -eq $script:GP) { return }
    $script:GP.Root.FindName('ResultList').ItemsSource = $null
    $script:GP = $null
}

Export-ModuleMember -Function New-PVGeneratorPage, Close-PVGeneratorPage
