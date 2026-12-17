# App icon

An original design for Password Vault: a white shield with a keyhole on a rounded blue tile,
in the app's accent colours (#4C8DFF to #1D3F9E).

| File | Use |
| --- | --- |
| `PasswordVault.svg` | Master artwork, 32 px and up. Edit this one. |
| `PasswordVault-small.svg` | Simplified version for 16, 20 and 24 px: less margin, bigger shield and keyhole, one flat colour. |
| `PasswordVault.ico` | Windows icon with 9 sizes (16, 20, 24, 32, 40, 48, 64, 128, 256). A copy lives in `src/UI/Assets/` for the app. Phase 8's EXE embeds it. |
| `pv-<size>.png` | Rendered sizes, for documents and the README. |

Where it appears: every window's title bar, taskbar button and Alt+Tab (`Get-PVAppIcon` in `Shell.psm1`),
the sidebar logo, the login window, the About dialog (vector `Icon.App` in `Styles.xaml`, drawn from the
same shapes), Desktop and Start-menu shortcuts (`build/New-Shortcut.ps1`) and the README.

To regenerate after editing the SVGs (any machine with `rsvg-convert` and Python Pillow):

```sh
for s in 256 128 64 48 40 32; do rsvg-convert -w $s -h $s PasswordVault.svg -o pv-$s.png; done
for s in 24 20 16; do rsvg-convert -w $s -h $s PasswordVault-small.svg -o pv-$s.png; done
python3 -c "from PIL import Image; S=[16,20,24,32,40,48,64,128,256]; I={s:Image.open(f'pv-{s}.png').convert('RGBA') for s in S}; I[256].save('PasswordVault.ico', sizes=[(s,s) for s in S], append_images=[I[s] for s in S if s!=256])"
cp PasswordVault.ico ../../src/UI/Assets/
```

If you change the shapes, update `Icon.App` in `src/UI/Themes/Styles.xaml` to match.
