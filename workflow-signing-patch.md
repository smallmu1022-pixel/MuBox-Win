# MuBox-Win 自签名 CI 补丁（供浏览器提交 workflow）

背景：Liu 2026-12-23 确认给预览版加自签名。GitHub App 无 workflows 写权限，
本文件内容需通过已登录浏览器编辑 `.github/workflows/windows-build.yml`
（分支 `feature/phase1-preview`）提交。注意：本地副本的 workflow 仍是旧名
`MuBox-Setup.exe`，远程现行版是 `MuBox-Slim-Setup.exe`，插入时按远程现行
文件名对齐，不要把旧名带回去。

证书：自签名代码签名证书 CN=MuBox（O=MuBox），RSA-4096，SHA-256，
有效期 2026-12-22 至 2036-12-19（10 年），SHA-256 指纹
`92:75:E6:EF:4E:41:9C:7B:FB:83:33:19:3B:23:0F:C7:B4:47:5C:76:47:36:7C:E7:87:0E:7C:40:8A:47:E6:A9`。
PFX 与密码由 Liu 本人保存，绝不进仓库。每个版本同一签名，发布者显示
MuBox；自签名不受 Windows 信任链认可，SmartScreen 仍会提示未知发布者，
这是预期行为，不要宣称已消除提示。

## Liu 需先在仓库添加两个 Secrets

仓库页 → Settings → Secrets and variables → Actions →
New repository secret，添加：

1. `MUBOX_SIGN_PFX_BASE64` — PFX 文件的 Base64 全文（一行）。
2. `MUBOX_SIGN_PASSWORD` — PFX 密码。

添加后重新运行 windows-build（Actions 页 Run workflow 或推新提交）。
未添加时签名步骤只打警告并跳过，产物为未签名，日志会明说，不假称已签。

## 插入步骤一：签 MuBox.exe

位置：`Verify requireAdministrator manifest is embedded` 步骤之后、
`Ensure NSIS (makensis)` 之前（先签 exe 再打进安装包）。

```yaml
      # Self-signed code signing (CN=MuBox, Liu 2026-12-23). Secrets:
      # MUBOX_SIGN_PFX_BASE64 + MUBOX_SIGN_PASSWORD. Without secrets the
      # build stays unsigned and says so loudly - never claim signed.
      - name: Sign MuBox.exe (self-signed, if secrets present)
        shell: pwsh
        env:
          MUBOX_SIGN_PFX_BASE64: ${{ secrets.MUBOX_SIGN_PFX_BASE64 }}
          MUBOX_SIGN_PASSWORD: ${{ secrets.MUBOX_SIGN_PASSWORD }}
        run: |
          if (-not $env:MUBOX_SIGN_PFX_BASE64 -or -not $env:MUBOX_SIGN_PASSWORD) {
            Write-Host "::warning::Signing secrets not set - MuBox.exe and installer will be UNSIGNED"
            "MUBOX_SIGNED=0" | Out-File -FilePath $env:GITHUB_ENV -Append -Encoding utf8
            exit 0
          }
          $pfx = Join-Path $env:RUNNER_TEMP "mubox-signing.pfx"
          [IO.File]::WriteAllBytes($pfx, [Convert]::FromBase64String($env:MUBOX_SIGN_PFX_BASE64))
          $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" |
            Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName
          if (-not $signtool) { throw "signtool.exe not found in Windows Kits" }
          "MUBOX_SIGNTOOL=$signtool" | Out-File -FilePath $env:GITHUB_ENV -Append -Encoding utf8
          function Sign-File($file) {
            & $signtool sign /fd SHA256 /f $pfx /p $env:MUBOX_SIGN_PASSWORD /d MuBox `
              /tr http://timestamp.digicert.com /td SHA256 $file
            if ($LASTEXITCODE -ne 0) {
              Write-Host "::warning::Timestamped signing failed for $file, retrying without timestamp"
              & $signtool sign /fd SHA256 /f $pfx /p $env:MUBOX_SIGN_PASSWORD /d MuBox $file
              if ($LASTEXITCODE -ne 0) { throw "signtool sign failed for $file" }
            }
            # Self-signed chain is untrusted by design, so verify by
            # signer thumbprint instead of signtool verify /pa.
            $cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new(
              $pfx, $env:MUBOX_SIGN_PASSWORD)
            $sig = Get-AuthenticodeSignature $file
            if (-not $sig.SignerCertificate -or
                $sig.SignerCertificate.Thumbprint -ne $cert.Thumbprint) {
              throw "$file is not signed by the MuBox certificate"
            }
            Write-Host "Signed $file with CN=MuBox thumbprint $($cert.Thumbprint)"
          }
          Sign-File "build\bin\MuBox.exe"
          "MUBOX_SIGNED=1" | Out-File -FilePath $env:GITHUB_ENV -Append -Encoding utf8
```

## 插入步骤二：签安装包并清理

位置：NSIS 构建步骤之后、两个 `upload-artifact` 之前。
文件名按远程现行版 `MuBox-Slim-Setup.exe`。

```yaml
      - name: Sign MuBox-Slim-Setup.exe (self-signed, if secrets present)
        shell: pwsh
        env:
          MUBOX_SIGN_PASSWORD: ${{ secrets.MUBOX_SIGN_PASSWORD }}
        run: |
          if ($env:MUBOX_SIGNED -ne "1") {
            Write-Host "::warning::Skipping installer signing - build is UNSIGNED"
            exit 0
          }
          $pfx = Join-Path $env:RUNNER_TEMP "mubox-signing.pfx"
          $file = "build\bin\MuBox-Slim-Setup.exe"
          & $env:MUBOX_SIGNTOOL sign /fd SHA256 /f $pfx /p $env:MUBOX_SIGN_PASSWORD /d MuBox `
            /tr http://timestamp.digicert.com /td SHA256 $file
          if ($LASTEXITCODE -ne 0) {
            Write-Host "::warning::Timestamped signing failed for $file, retrying without timestamp"
            & $env:MUBOX_SIGNTOOL sign /fd SHA256 /f $pfx /p $env:MUBOX_SIGN_PASSWORD /d MuBox $file
            if ($LASTEXITCODE -ne 0) { throw "signtool sign failed for $file" }
          }
          $cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new(
            $pfx, $env:MUBOX_SIGN_PASSWORD)
          $sig = Get-AuthenticodeSignature $file
          if (-not $sig.SignerCertificate -or
              $sig.SignerCertificate.Thumbprint -ne $cert.Thumbprint) {
            throw "$file is not signed by the MuBox certificate"
          }
          Write-Host "Signed $file with CN=MuBox thumbprint $($cert.Thumbprint)"
      - name: Remove signing certificate from runner
        if: always()
        shell: pwsh
        run: |
          $pfx = Join-Path $env:RUNNER_TEMP "mubox-signing.pfx"
          if (Test-Path $pfx) { Remove-Item $pfx -Force }
```

## 验证判据（区分真签与假签）

- CI 日志出现两行 `Signed ... with CN=MuBox thumbprint ...`，且指纹与
  PFX 证书一致；无 secret 时日志是 `UNSIGNED` 警告。
- 真机：右键 MuBox.exe / MuBox-Slim-Setup.exe → 属性 → 数字签名，
  签名者为 MuBox；SmartScreen 仍提示未知发布者（自签名预期）。

## 版本注入与元数据验证（与签名步骤一并提交）

背景：Liu 2026-12-23 要求签名/密钥/版本号/包名所有相关都加上。
版本号单一来源是 `wails.json` 的 `info.productVersion`（当前
0.2.0）；程序内版本在 `internal/appinfo.Version`（var），关于页
与 UA 都读它。CI 构建时必须把 wails.json 的版本注入，并验证
产物文件属性，不一致直接失败。

1. 修改 `Build MuBox.exe with embedded slim kernel` 步骤：先读
   wails.json 版本，再带 ldflags 构建（bash）：

   ```bash
   VERSION=$(python3 -c "import json;print(json.load(open('wails.json'))['info']['productVersion'])")
   test -n "$VERSION"
   wails build -platform windows/amd64 -tags "mubox_core with_quic with_utls with_clash_api with_low_memory" -ldflags "-X mubox-win/internal/appinfo.Version=$VERSION"
   ```

   （windows-latest 的 bash 有 python3；若不可用改用 pwsh
   ConvertFrom-Json 读版本后同样拼 -ldflags。注意 wails build
   的 -ldflags 会透传给 go build。）

2. 在 `Verify requireAdministrator manifest is embedded` 之后
   新增元数据验证步骤（pwsh），exe 与安装包都验：

   ```powershell
   $wails = Get-Content wails.json -Raw | ConvertFrom-Json
   $version = $wails.info.productVersion
   foreach ($f in @("build\bin\MuBox.exe", "build\bin\MuBox-Slim-Setup.exe")) {
     $vi = (Get-Item $f).VersionInfo
     if ($vi.ProductName -ne "MuBox") { throw "$f ProductName=$($vi.ProductName)" }
     if ($vi.CompanyName -ne "MuBox") { throw "$f CompanyName=$($vi.CompanyName)" }
     if ($vi.ProductVersion -notlike "$version*") { throw "$f ProductVersion=$($vi.ProductVersion) != $version" }
     if ($vi.FileVersion -notlike "$version*") { throw "$f FileVersion=$($vi.FileVersion) != $version" }
     if ($vi.LegalCopyright -notlike "*GPL-3.0*") { throw "$f LegalCopyright=$($vi.LegalCopyright)" }
     Write-Host "$f metadata OK: $($vi.ProductName) $($vi.ProductVersion) $($vi.CompanyName)"
   }
   ```

   安装包那条要放在 NSIS 步骤之后（或拆成两个验证步骤：exe
   验证紧跟构建，安装包验证紧跟 NSIS、签名之前）。签名不改变
   VersionInfo，先验后签即可。

判据：CI 日志两行 `metadata OK: MuBox 0.2.0... MuBox`；真机
右键 MuBox.exe / MuBox-Slim-Setup.exe → 属性 → 详细信息：
产品名称 MuBox、公司 MuBox、文件版本/产品版本 0.2.0、版权
GPL-3.0；关于页显示 v0.2.0；卸载列表显示 MuBox 0.2.0 /
发布者 MuBox。
