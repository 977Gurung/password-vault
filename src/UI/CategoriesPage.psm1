#Requires -Version 7.6
<#
.SYNOPSIS Code-behind for the Categories page: list, add, rename, delete.
#>
Set-StrictMode -Version Latest

$script:CP = $null

function Get-PVCategoriesControl { param([string] $Name) return $script:CP.Root.FindName($Name) }

function Reset-PVCategoryForm {
    $script:CP.EditingIdHex = ''
    (Get-PVCategoriesControl 'FormTitle').Text = 'New category'
    (Get-PVCategoriesControl 'SaveButton').Content = 'Add category'
    (Get-PVCategoriesControl 'DeleteButton').IsEnabled = $false
    (Get-PVCategoriesControl 'NameBox').Text = ''
    (Get-PVCategoriesControl 'DescriptionBox').Text = ''
    (Get-PVCategoriesControl 'FormError').Text = ''
}

function Update-PVCategoriesPage {
    param([string] $SelectIdHex = '')
    $list = Get-PVCategoriesControl 'CategoryList'
    $items = @(Get-PVCategoryList -Context $script:CP.Context)
    $list.ItemsSource = $items
    if ($SelectIdHex) { $list.SelectedItem = ($items | Where-Object IdHex -eq $SelectIdHex | Select-Object -First 1) }
    if ($script:CP.OnChanged) { & $script:CP.OnChanged }
}

function Get-PVCategoryErrorText {
    param($ErrorRecord)
    $e = $ErrorRecord.Exception
    while ($e.InnerException -and $e.Message -notmatch '^PV-') { $e = $e.InnerException }
    if ($e.Message -match '^PV-[A-Z]+-\d{3}: (.*)$') { return $Matches[1] }
    if ($script:CP.OnError) { try { & $script:CP.OnError $ErrorRecord } catch { } }
    return 'The change could not be saved. Details are in the application log.'
}

function New-PVCategoriesPage {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $UiDirectory,
        [Parameter(Mandatory)] $Context,
        [scriptblock] $OnChanged,
        [scriptblock] $OnError
    )
    $root = Import-PVXaml -Path (Join-Path $UiDirectory 'CategoriesPage.xaml')
    $script:CP = @{ Root = $root; Context = $Context; EditingIdHex = ''; OnChanged = $OnChanged; OnError = $OnError }

    (Get-PVCategoriesControl 'CategoryList').Add_SelectionChanged({
        $item = (Get-PVCategoriesControl 'CategoryList').SelectedItem
        if ($null -eq $item) { return }
        $script:CP.EditingIdHex = $item.IdHex
        (Get-PVCategoriesControl 'FormTitle').Text = 'Edit category'
        (Get-PVCategoriesControl 'SaveButton').Content = 'Save changes'
        (Get-PVCategoriesControl 'DeleteButton').IsEnabled = $true
        (Get-PVCategoriesControl 'NameBox').Text = $(if ($item.Damaged) { '' } else { $item.Name })
        (Get-PVCategoriesControl 'DescriptionBox').Text = $item.Description
        (Get-PVCategoriesControl 'FormError').Text = ''
    })

    (Get-PVCategoriesControl 'ClearButton').Add_Click({
        (Get-PVCategoriesControl 'CategoryList').SelectedItem = $null
        Reset-PVCategoryForm
    })

    (Get-PVCategoriesControl 'SaveButton').Add_Click({
        $name = (Get-PVCategoriesControl 'NameBox').Text
        $desc = (Get-PVCategoriesControl 'DescriptionBox').Text
        try {
            if ($script:CP.EditingIdHex) {
                Rename-PVCategory -Context $script:CP.Context -IdHex $script:CP.EditingIdHex -Name $name -Description $desc
                Update-PVCategoriesPage -SelectIdHex $script:CP.EditingIdHex
            }
            else {
                $id = New-PVCategory -Context $script:CP.Context -Name $name -Description $desc
                Reset-PVCategoryForm
                Update-PVCategoriesPage -SelectIdHex $id
            }
        }
        catch { (Get-PVCategoriesControl 'FormError').Text = Get-PVCategoryErrorText $_ }
    })

    (Get-PVCategoriesControl 'DeleteButton').Add_Click({
        $item = (Get-PVCategoriesControl 'CategoryList').SelectedItem
        if ($null -eq $item) { return }
        $msg = if ($item.Count -gt 0) { "Its $($item.Count) credential(s) will be kept, without a category." } else { 'It has no credentials.' }
        if ((Show-PVDialog -Heading "Delete the category `"$($item.Name)`"?" -Message $msg -Kind Warning -Buttons YesNo -YesText 'Delete' -Destructive) -ne 'Yes') { return }
        try {
            Remove-PVCategory -Context $script:CP.Context -IdHex $item.IdHex -Confirm:$false
            Reset-PVCategoryForm
            Update-PVCategoriesPage
        }
        catch { (Get-PVCategoriesControl 'FormError').Text = Get-PVCategoryErrorText $_ }
    })

    Update-PVCategoriesPage
    return $root
}

function Close-PVCategoriesPage {
    [CmdletBinding()]
    param()
    $script:CP = $null
}

Export-ModuleMember -Function New-PVCategoriesPage, Close-PVCategoriesPage
