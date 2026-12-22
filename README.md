# MuBox-Win

MuBox 的 Windows 桌面版骨架：Go + Wails v2，原生亚克力（玻璃）半透明窗口，前端为无构建步骤的静态页面。

## 结构

- `main.go` / `app.go` — Wails 入口与 Go 绑定（示例 `Greet`）
- `frontend/dist/` — 静态前端（`index.html` / `style.css` / `main.js`），玻璃拟态样式
- `wails.json` — Wails 项目配置
- `.github/workflows/windows-build.yml` — Windows 构建流水线

## 本地运行

需要 Go 1.23+ 与 Wails CLI：

```powershell
go install github.com/wailsapp/wails/v2/cmd/wails@v2.10.1
go mod tidy
wails dev
```

## 构建

推送到 `main` 或手动触发 `windows-build` 工作流后，在 Actions 的构建产物中下载 `MuBox-Win.exe`。本地构建：

```powershell
wails build -platform windows/amd64
```
