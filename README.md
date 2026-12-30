# GitHubAccel

> **声明：本项目 100% 由 AI 制作。** 代码、界面、文档均由 AI 生成，人工仅负责提出需求与测试反馈。

纯 Win32 的 GitHub 加速小工具：**hosts 接管 + 本地 443 SNI 反向代理 + 多 DoH 解析 + TLS 证书校验择优**。

单文件源码（`src/main.cpp`），MSVC 静态链接，零第三方依赖，单个 exe 拷贝即用。

> 不安装根证书、不解密 HTTPS：只按 TLS SNI 转发原始字节流，证书校验始终由浏览器端到端完成。

## 特性

- **SNI 透传反代**：hosts 把加速域名指向本机回环地址，本地 443 读取 ClientHello 的 SNI 后转发到选出的上游 IP；不终结 TLS，不引入任何根证书。
- **连接即验证 + 并发竞速**：同时向同一域名的全部候选 IP（最多 6 个）发送真实 ClientHello，最先收到 ServerHello、证书 SAN 覆盖目标域名、且不是返回 400 / `Fastly unknown domain` 的坏节点获胜。Fastly 的 4 个 IP 里常有两个丢包，串行等待会拖垮首屏，竞速后稳定在 0.3~0.8 秒。
- **多 DoH 解析**：并行查询 `doh.pub`、`dns.alidns.com`、`doh.360.cn` 并合并去重候选（首选源排前），任一源返回失效或污染 IP 时由其它源兜底；全部失败回退系统 DNS。缓存 10 分钟，已选节点黏滞，不在后台周期重排 IP；候选全部不可达时缓存立即失效并重新解析。
- **每域名独立回环 IP**：`127.0.0.1`、`127.0.0.2`… 逐个分配，避免浏览器 HTTP/2 连接合并把 `github.com` 的请求复用到 `raw.githubusercontent.com` 的连接上而收到 `Fastly error: unknown domain`。
- **连通性检测**：多线程并发（最多 16 路），先解析 A 记录，再对 `https://域名/` 发真实 HTTPS 请求，拿到任意 HTTP 响应即通过；识别 400 异常节点并分类超时 / 无法连接 / 连接中断。
- **流量监控**：实时速率统计、曲线与按域名/上游 IP 的流量明细。
- **单实例保护**：重复启动不会出现两个实例争抢 443 监听与 hosts。弹窗让用户选择：**保持运行**（把已有窗口唤到前台，即使缩在托盘）或**关闭旧程序并启动新进程**（先让旧实例停止加速、还原 hosts 后退出，再由新进程接管；旧版本实例不认识退出通知时会被自动结束）。
- **界面**：Win32 自绘界面，浅色 / 深色主题，系统级 DPI 感知，主窗口内存双缓冲防闪烁；最小化到任务栏，关闭按钮收起托盘（加速在后台继续），托盘菜单「退出」才真正退出并还原 hosts。
- **规则可编辑**：`rules.txt` 支持 `on/off 域名 auto` 与 `proxy=IP:端口`；备份文件 `hosts_original.bak` 用于还原 hosts。
- **hosts 管理**：「网络检测」页提供「打开 hosts」（记事本打开系统 hosts，未提权时自动请求 UAC）与「还原 hosts」（带二次确认，加速中会先停止加速再还原）。
- **异常退出恢复**：加速中若进程被强制结束（任务管理器结束任务、崩溃、断电），下次启动会凭 `hosts_active.flag` 标记自动还原 hosts；还原需要管理员权限，若本次是普通权限启动，会保留备份并在界面提示点「还原 hosts」提权修复。

## 系统要求

- Windows 10 / 11 x64（Windows 10 1809 及以上体验完整；更高版本仅影响深色标题栏）
- 管理员权限（修改 hosts 与监听 443 需要，程序会自动弹 UAC 提权）
- 无需安装 .NET、VC++ 运行库或任何第三方组件
- 需关闭系统代理 / 其它加速器（Steam++、Clash 等占用 443 或接管系统代理会使本程序不生效）

## 使用

1. 下载 Release 中的 `GitHubAccel-v1.1.2-win64.zip`，解压到非受保护目录（如桌面、`D:\Tools\GitHubAccel`）。
2. 运行 `GitHubAccel.exe`，在「加速服务」页点击「开始加速」并同意 UAC。
3. 加速启动后会自动进入「流量监控」页。
4. 停止加速并还原 hosts：点击「停止加速」，或在托盘右键「退出」。

## 构建

需要 Visual Studio（含 MSVC v145 工具集与 Windows 10/11 SDK）。在「x64 Native Tools Command Prompt」中：

```bat
cd src
rc /nologo /c65001 /fo Resource.res Resource.rc
cl /nologo /MT /O2 /std:c++20 /EHsc /utf-8 /DUNICODE /D_UNICODE /Fe:GitHubAccel.exe main.cpp Resource.res ^
   /link /SUBSYSTEM:WINDOWS user32.lib gdi32.lib advapi32.lib shell32.lib ole32.lib ^
   winhttp.lib ws2_32.lib iphlpapi.lib comctl32.lib uxtheme.lib dwmapi.lib
```

或直接运行根目录的 `build.bat`（首次会自动由 `src/app.ico.b64` 解码出图标 `app.ico`）。GitHub Actions 每次推送也会自动构建并上传 artifact（见 `.github/workflows/build.yml`）。

## 规则文件 `rules.txt`

与 exe 放在同一目录，首次启动自动生成：

```text
# 每行格式：on/off  域名  auto  或  proxy=IP:端口
on  github.com  auto
on  raw.githubusercontent.com  auto
# 也可把某个域名交给上游代理：
# on  raw.githubusercontent.com  proxy=127.0.0.1:7890
```

## 工作原理简述

1. 启动加速时枚举启用规则，把每个域名写入 hosts 指向各自独立的 `127.0.0.x`，并在这些地址上监听 443（以及 80）。
2. 浏览器连接后，本地线程读取首个 TLS 记录，解析 ClientHello 中的 SNI 得到目标域名。
3. 按该域名的候选列表（DoH / 缓存 / 系统 DNS）依次尝试建连；用客户端真实的 ClientHello 或探测握手验证可用性，并校验证书覆盖与 400 坏节点。
4. 选定上游后双向转发原始字节流，直到任一端关闭或空闲超时。

## 致谢

- 加速思路与连通性检测语义参考了开源项目 [Watt Toolkit (Steam++)](https://github.com/BeyondDimension/SteamTools)。
- TLS 握手与证书校验基于 Windows 自带 Schannel / CryptoAPI 与 WinHTTP。

## 免责声明

本项目仅用于学习网络编程与改善个人网络访问体验。使用本工具即表示你同意：

- 仅修改本机 hosts 与本地回环监听，不代理、不转发任何第三方流量；
- 遵守所在地法律法规以及 GitHub 的服务条款；
- 因使用本程序产生的任何直接或间接后果由使用者自行承担。

## License

[MIT](LICENSE)
