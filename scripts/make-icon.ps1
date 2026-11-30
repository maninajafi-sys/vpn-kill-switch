<#
.SYNOPSIS
    Generates src\KillSwitch.App\Assets\app.ico (shield with keyhole) in 16/24/32/48/64/128/256 px.
#>
param([string]$Out = (Join-Path $PSScriptRoot '..\src\KillSwitch.App\Assets\app.ico'))
Add-Type -AssemblyName System.Drawing
$ErrorActionPreference = 'Stop'

function New-ShieldPng([int]$size) {
    $bmp = New-Object System.Drawing.Bitmap($size, $size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'
    $g.Clear([System.Drawing.Color]::Transparent)
    $s = $size / 64.0
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $pts = @(
        [System.Drawing.PointF]::new(32*$s, 3*$s),
        [System.Drawing.PointF]::new(56*$s, 12*$s),
        [System.Drawing.PointF]::new(56*$s, 30*$s)
    )
    $path.AddLine($pts[0], $pts[1]); $path.AddLine($pts[1], $pts[2])
    $path.AddBezier([System.Drawing.PointF]::new(56*$s, 30*$s), [System.Drawing.PointF]::new(56*$s, 46*$s),
                    [System.Drawing.PointF]::new(44*$s, 56*$s), [System.Drawing.PointF]::new(32*$s, 61*$s))
    $path.AddBezier([System.Drawing.PointF]::new(32*$s, 61*$s), [System.Drawing.PointF]::new(20*$s, 56*$s),
                    [System.Drawing.PointF]::new(8*$s, 46*$s), [System.Drawing.PointF]::new(8*$s, 30*$s))
    $path.AddLine([System.Drawing.PointF]::new(8*$s, 30*$s), [System.Drawing.PointF]::new(8*$s, 12*$s))
    $path.CloseFigure()
    $rect = New-Object System.Drawing.RectangleF(0, 0, $size, $size)
    $brush = New-Object System.Drawing.Drawing2D.LinearGradientBrush($rect,
        [System.Drawing.Color]::FromArgb(255, 79, 70, 229), [System.Drawing.Color]::FromArgb(255, 16, 185, 129), 60.0)
    $g.FillPath($brush, $path)
    $white = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::White)
    $g.FillEllipse($white, 25*$s, 20*$s, 14*$s, 14*$s)
    $kp = New-Object System.Drawing.Drawing2D.GraphicsPath
    $kp.AddPolygon(@([System.Drawing.PointF]::new(29*$s, 30*$s), [System.Drawing.PointF]::new(35*$s, 30*$s),
                     [System.Drawing.PointF]::new(37*$s, 46*$s), [System.Drawing.PointF]::new(27*$s, 46*$s)))
    $g.FillPath($white, $kp)
    $g.Dispose()
    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
    return $ms
}

$sizes = 16, 24, 32, 48, 64, 128, 256
$images = New-Object 'System.Collections.Generic.List[byte[]]'
foreach ($sz in $sizes) { $images.Add((New-ShieldPng $sz).ToArray()) }
New-Item -ItemType Directory -Force -Path (Split-Path $Out) | Out-Null
$fs = [System.IO.File]::Create($Out)
$bw = New-Object System.IO.BinaryWriter($fs)
$bw.Write([uint16]0); $bw.Write([uint16]1); $bw.Write([uint16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $sz = $sizes[$i]; $len = $images[$i].Length
    $bw.Write([byte]($(if ($sz -ge 256) { 0 } else { $sz }))); $bw.Write([byte]($(if ($sz -ge 256) { 0 } else { $sz })))
    $bw.Write([byte]0); $bw.Write([byte]0); $bw.Write([uint16]1); $bw.Write([uint16]32)
    $bw.Write([uint32]$len); $bw.Write([uint32]$offset)
    $offset += $len
}
foreach ($img in $images) { $bw.Write($img) }
$bw.Dispose()
Write-Host "Icon written to $Out"
