// ============================================================================
// GitHub 加速工具 · M6（hosts 接管 + 本地 443 SNI 反代 + 多 DoH / TLS 证书校验择优
//                      + 网络检测页 + 深浅双主题自绘界面 + 托盘）
// 纯 Win32 + Winsock + WinHTTP，MSVC /MT 静态链接，零外部依赖，单 exe 可进内网
// 不安装证书、不解密 HTTPS：只按 TLS SNI 转发原始字节流，证书校验由浏览器完成
// ============================================================================
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <shellapi.h>
#include <dwmapi.h>
#include <wininet.h>
#include <winhttp.h>
#include <windns.h>
#include <wincrypt.h>
#include <iphlpapi.h>
#include "resource.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <map>
#include <memory>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "wininet.lib")
#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "dnsapi.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "iphlpapi.lib")

#ifndef GET_X_LPARAM
#define GET_X_LPARAM(lp) ((int)(short)LOWORD(lp))
#define GET_Y_LPARAM(lp) ((int)(short)HIWORD(lp))
#endif

// ---------------------- 控件 ID ----------------------
#define IDC_BTN_TOGGLE     2001
#define IDC_BTN_DELETE     2002
#define IDC_BTN_RELOAD     2003
#define IDC_BTN_RESET      2004
#define IDC_BTN_START      2005
#define IDC_BTN_ADD        2006
#define IDC_BTN_TEST       2007
#define IDC_BTN_OPENRULE   2008
#define IDC_BTN_DIAG_ALL   2009
#define IDC_BTN_DIAG_REFRESH 2010
#define IDC_BTN_FIXHOSTS   2011
#define IDC_BTN_THEME      2012
#define IDC_BTN_FLOW_CLEAR 2013
#define IDC_BTN_FLOW_PAUSE 2014
#define IDC_BTN_OPENHOSTS  2015
#define IDC_EDIT_DOMAIN    1005
#define IDC_EDIT_MODE      1006
#define ID_TRAY_SHOW       3001
#define ID_TRAY_RELOAD     3002
#define ID_TRAY_EXIT       3003
#define WM_APP_TRAY        (WM_APP + 1)
#define WM_APP_LOG         (WM_APP + 2)
#define WM_APP_DIAG        (WM_APP + 3)
// 另一实例请求接管：收到后按托盘“退出”路径退出（停止加速、还原 hosts、清理托盘图标）
#define WM_APP_GRACEFUL_EXIT (WM_APP + 4)

// ---------------------- 双主题配色（默认浅色，可切换深色） ----------------------
struct Theme {
    COLORREF bg, card, head, rowAlt, rowHover, rowSel, border, rowLine;
    COLORREF text, muted, ok, warn, danger, accent, accentDown;
    COLORREF btn2Bg, btn2Down, btnText, btn2Border;
};
static const Theme THEME_LIGHT = {
    RGB(243, 246, 251), RGB(255, 255, 255), RGB(249, 251, 254),
    RGB(250, 252, 255), RGB(236, 243, 255), RGB(219, 234, 255),
    RGB(220, 228, 240), RGB(235, 240, 247),
    RGB(32, 41, 56), RGB(112, 125, 143),
    RGB(24, 165, 94), RGB(205, 132, 14), RGB(216, 62, 74),
    RGB(40, 120, 230), RGB(28, 96, 196),
    RGB(255, 255, 255), RGB(218, 228, 242), RGB(255, 255, 255), RGB(206, 216, 232)
};
static const Theme THEME_DARK = {
    RGB(23, 26, 35), RGB(32, 36, 49), RGB(26, 30, 41),
    RGB(37, 42, 56), RGB(45, 51, 68), RGB(45, 72, 112),
    RGB(58, 66, 86), RGB(44, 50, 66),
    RGB(236, 240, 248), RGB(148, 158, 178),
    RGB(76, 211, 137), RGB(242, 184, 76), RGB(235, 98, 108),
    RGB(72, 149, 239), RGB(52, 118, 196),
    RGB(52, 58, 76), RGB(42, 47, 62), RGB(255, 255, 255), RGB(66, 75, 96)
};
static Theme g_th = THEME_LIGHT;
static int g_theme = 0;              // 0=浅色 1=深色
#define CLR_BG          g_th.bg
#define CLR_CARD        g_th.card
#define CLR_HEAD        g_th.head
#define CLR_ROW_ALT     g_th.rowAlt
#define CLR_ROW_HOVER   g_th.rowHover
#define CLR_ROW_SEL     g_th.rowSel
#define CLR_BORDER      g_th.border
#define CLR_ROW_LINE    g_th.rowLine
#define CLR_TEXT        g_th.text
#define CLR_MUTED       g_th.muted
#define CLR_OK          g_th.ok
#define CLR_WARN        g_th.warn
#define CLR_DANGER      g_th.danger
#define CLR_ACCENT      g_th.accent
#define CLR_ACCENT_DOWN g_th.accentDown
#define CLR_BTN2_BG     g_th.btn2Bg
#define CLR_BTN2_DOWN   g_th.btn2Down
#define CLR_BTN2_BORDER g_th.btn2Border
#define CLR_BTN_TEXT    g_th.btnText

static const unsigned short SNI_PORT  = 443;
static const unsigned short PROXY_PORT = 1080;
static const wchar_t* HOSTS_BEGIN = L"# GitHubAccel-BEGIN";
static const wchar_t* HOSTS_END   = L"# GitHubAccel-END";

// ---------------------- 全局状态 ----------------------
struct Rule {
    bool enabled = true;
    std::wstring domain;
    std::wstring mode = L"auto";   // auto 或 proxy=IP:端口
};

struct DiagItem {
    std::wstring name;
    std::wstring domain;
    std::wstring ip = L"检测中…";
    std::wstring status = L"未检测";
    int latency = 0;   // 0=未测, -1=失败, -2=进行中, >0=毫秒
};

struct DiagResult {
    std::wstring domain;
    std::wstring ip;
    std::wstring status;
    int latency = -1;
    int gen = 0;   // 所属检测轮次；与当前轮次不符即丢弃（已取消/已重新开始）
};

static std::vector<Rule> g_rules;
static std::vector<Rule> g_proxyRules;
static CRITICAL_SECTION  g_ruleCs;
static CRITICAL_SECTION  g_dnsCs;
static CRITICAL_SECTION  g_diagCs;

static HBRUSH g_hBgBrush = nullptr;
static HBRUSH g_hCardBrush = nullptr;
static HFONT  g_hFont = nullptr;
static HFONT  g_hFontTitle = nullptr;
static HFONT  g_hFontSmall = nullptr;
static HWND   g_hMainHwnd = nullptr;
static HWND   g_hRuleList = nullptr;
static HWND   g_hDiagList = nullptr;
static HWND   g_hFlowList = nullptr;
static HWND   g_hEditDomain = nullptr;
static HWND   g_hEditMode = nullptr;
static HWND   g_hBtnStart = nullptr;
static HWND   g_hotBtn = nullptr;            // 当前鼠标悬停的自绘按钮（统一样式的悬停高亮）
static WNDPROC g_btnOldProc = nullptr;       // 自绘按钮的原始 BUTTON 窗口过程
static HICON  g_hAppIcon = nullptr;
static NOTIFYICONDATAW g_nid = {};
static bool g_reallyExit = false;      // 仅托盘“退出”才置位，其余关闭只收起到托盘
static bool g_trayHintShown = false;   // 首次收起时的气泡提示只弹一次

static int g_tab = 0;                 // 0=加速服务 1=网络检测 2=流量监控
static int g_listSel = 0;
static int g_listScroll = 0;
static int g_listHover = -1;
static int g_diagScroll = 0;
static int g_diagHover = -1;
static int g_flowScroll = 0;
static int g_flowHover = -1;
static const int ROW_H = 36;
static const int HEAD_H = 36;
static const int SCROLL_W = 10;
static const int DESIGN_W = 760;
static const int DESIGN_H = 630;

// ---------------------- 统一布局（控件与绘制共用，杜绝错位） ----------------------
struct Layout {
    int W = DESIGN_W, H = DESIGN_H;
    RECT top, logo, badge, btnTheme, btnStart;
    RECT tab[3];
    RECT stat, ruleCard, ruleList, logCard;
    RECT svcBtn[6];
    RECT inputLabel, editDomain, editMode, addBtn;
    RECT diagBtn[4], summary, diagCard, diagList;
    RECT flowBtn[2], flowStat[3], flowChart, flowCard, flowList;
};
static Layout g_L;

static void ComputeLayout(int W, int H)
{
    g_L.W = std::max(DESIGN_W, W);
    g_L.H = std::max(DESIGN_H, H);
    int w = g_L.W, h = g_L.H;
    const int m = 16;
    g_L.top      = { m, 14, w - m, 90 };
    g_L.logo     = { 30, 28, 76, 74 };
    g_L.btnTheme = { w - 164, 46, w - 30, 78 };
    g_L.badge    = { w - 294, 38, w - 174, 68 };
    g_L.btnStart = { w - 154, 100, w - 32, 136 };
    g_L.tab[0]   = { 16, 100, 150, 136 };
    g_L.tab[1]   = { 158, 100, 292, 136 };
    g_L.tab[2]   = { 300, 100, 434, 136 };

    int btnY = h - 144;
    g_L.stat     = { m, 146, w - m, 180 };
    g_L.ruleCard = { m, 188, w - m, btnY - 8 };
    g_L.ruleList = { m + 8, 196, w - m - 8, btnY - 10 };
    g_L.logCard  = { m, h - 62, w - m, h - 18 };

    const int weights[6] = { 100, 100, 100, 100, 120, 152 };
    int totalW = w - 2 * m - 5 * 8, sumW = 672;
    int x = m;
    for (int i = 0; i < 6; ++i) {
        int bw = (i == 5) ? (m + totalW - x) : (totalW * weights[i] / sumW);
        g_L.svcBtn[i] = { x, btnY, x + bw, btnY + 34 };
        x += bw + 8;
    }

    int inputY = h - 102;
    g_L.inputLabel  = { 18, inputY, 92, inputY + 32 };
    g_L.addBtn      = { w - m - 156, inputY, w - m, inputY + 32 };
    g_L.editMode    = { g_L.addBtn.left - 8 - 220, inputY, g_L.addBtn.left - 8, inputY + 32 };
    g_L.editDomain  = { 96, inputY, g_L.editMode.left - 8, inputY + 32 };

    g_L.diagBtn[0] = { 16, 146, 116, 180 };
    g_L.diagBtn[1] = { 124, 146, 224, 180 };
    g_L.diagBtn[2] = { 232, 146, 332, 180 };
    g_L.diagBtn[3] = { 340, 146, 440, 180 };
    g_L.summary    = { 454, 146, w - m, 180 };
    g_L.diagCard   = { m, 188, w - m, h - 18 };
    g_L.diagList   = { m + 8, 196, w - m - 8, h - 26 };

    g_L.flowBtn[0] = { 16, 146, 126, 180 };
    g_L.flowBtn[1] = { 134, 146, 244, 180 };
    int statGap = 8, statW = (w - 2 * m - 2 * statGap) / 3;
    for (int i = 0; i < 3; ++i) {
        int sx = m + i * (statW + statGap);
        g_L.flowStat[i] = { sx, 188, sx + statW, 236 };
    }
    g_L.flowChart = { m, 244, w - m, 424 };
    g_L.flowCard  = { m, 432, w - m, h - 18 };
    g_L.flowList  = { m + 8, 440, w - m - 8, h - 26 };
}

// ---------------------- 流量统计（按域名累计上下行与连接数） ----------------------
struct FlowStat {
    std::wstring host;
    volatile LONG conns = 0;
    volatile LONG64 down = 0;
    volatile LONG64 up = 0;
};
struct FlowRow {
    std::wstring host;
    LONG conns = 0;
    LONG64 down = 0;
    LONG64 up = 0;
};
static CRITICAL_SECTION g_flowCs;
static std::map<std::wstring, std::shared_ptr<FlowStat>> g_flowMap;
static std::vector<FlowRow> g_flowRows;
static volatile LONG64 g_flowTotalDown = 0;
static volatile LONG64 g_flowTotalUp = 0;
static volatile LONG64 g_flowLastDown = 0;
static volatile LONG64 g_flowLastUp = 0;
static int g_flowDownSpeed = 0;      // B/s
static int g_flowUpSpeed = 0;        // B/s
static int g_flowChartDown[60] = {};
static int g_flowChartUp[60] = {};
static int g_flowChartPos = 0;
static bool g_flowPaused = false;

static std::shared_ptr<FlowStat> GetFlowStat(const std::wstring& host)
{
    EnterCriticalSection(&g_flowCs);
    auto it = g_flowMap.find(host);
    if (it == g_flowMap.end()) {
        auto s = std::make_shared<FlowStat>();
        s->host = host;
        g_flowMap[host] = s;
        LeaveCriticalSection(&g_flowCs);
        return s;
    }
    auto s = it->second;
    LeaveCriticalSection(&g_flowCs);
    return s;
}

static void ResetFlowStats()
{
    EnterCriticalSection(&g_flowCs);
    g_flowMap.clear();
    g_flowRows.clear();
    LeaveCriticalSection(&g_flowCs);
    InterlockedExchange64(&g_flowTotalDown, 0);
    InterlockedExchange64(&g_flowTotalUp, 0);
    InterlockedExchange64(&g_flowLastDown, 0);
    InterlockedExchange64(&g_flowLastUp, 0);
    g_flowDownSpeed = g_flowUpSpeed = 0;
    memset(g_flowChartDown, 0, sizeof(g_flowChartDown));
    memset(g_flowChartUp, 0, sizeof(g_flowChartUp));
    g_flowChartPos = 0;
}

static void SampleFlowStats()
{
    LONG64 d = InterlockedCompareExchange64(&g_flowTotalDown, 0, 0);
    LONG64 u = InterlockedCompareExchange64(&g_flowTotalUp, 0, 0);
    LONG64 dd = std::max<LONG64>(0, d - InterlockedCompareExchange64(&g_flowLastDown, 0, 0));
    LONG64 du = std::max<LONG64>(0, u - InterlockedCompareExchange64(&g_flowLastUp, 0, 0));
    InterlockedExchange64(&g_flowLastDown, d);
    InterlockedExchange64(&g_flowLastUp, u);
    g_flowDownSpeed = (int)dd;
    g_flowUpSpeed = (int)du;
    if (!g_flowPaused) {
        g_flowChartDown[g_flowChartPos] = g_flowDownSpeed;
        g_flowChartUp[g_flowChartPos] = g_flowUpSpeed;
        g_flowChartPos = (g_flowChartPos + 1) % 60;
    }
    EnterCriticalSection(&g_flowCs);
    g_flowRows.clear();
    for (const auto& kv : g_flowMap) {
        const auto& s = kv.second;
        g_flowRows.push_back({ s->host,
            InterlockedCompareExchange(&s->conns, 0, 0),
            InterlockedCompareExchange64(&s->down, 0, 0),
            InterlockedCompareExchange64(&s->up, 0, 0) });
    }
    LeaveCriticalSection(&g_flowCs);
    std::sort(g_flowRows.begin(), g_flowRows.end(),
        [](const FlowRow& a, const FlowRow& b) { return a.down + a.up > b.down + b.up; });
}

static std::wstring FormatBytes(LONG64 bytes)
{
    if (bytes < 1024) return std::to_wstring(bytes) + L" B";
    if (bytes < 1024 * 1024) return std::to_wstring(bytes / 1024) + L" KB";
    if (bytes < 1024LL * 1024 * 1024) return std::to_wstring(bytes / (1024 * 1024)) + L" MB";
    return std::to_wstring(bytes / (1024LL * 1024 * 1024)) + L" GB";
}

static std::vector<DiagItem> g_diag;
static std::atomic<int> g_diagQueue{ -1 };
static std::atomic<bool> g_diagRunning{ false };
static std::atomic<int> g_diagGen{ 0 };   // 检测轮次：每次开始/取消自增，旧轮次结果一律作废

static std::atomic<bool> g_accelRun{ false };
static volatile LONG g_connTotal = 0;
static volatile LONG g_activeConns = 0;
static SOCKET g_hProxySock = INVALID_SOCKET;
static HANDLE g_hProxyThread = nullptr;
// 每个加速域名在 hosts 中映射到独立的回环 IP（127.0.0.1、127.0.0.2…），
// 因此 443/80 需要在每个用到的回环地址上各监听一份
static std::vector<SOCKET> g_sniSocks;
static std::vector<SOCKET> g_httpSocks;
static std::vector<HANDLE> g_listenThreads;

static std::wstring g_lastLog = L"就绪 · 点“启动加速”接管 hosts 与本地 443";
static bool g_logError = false;
static bool g_hostsWarn = false;
static bool g_lastRunning = false;

// ---------------------- 字符串与文件工具 ----------------------
static std::wstring Trim(const std::wstring& s)
{
    size_t a = s.find_first_not_of(L" \t\r\n");
    if (a == std::wstring::npos) return L"";
    size_t b = s.find_last_not_of(L" \t\r\n");
    return s.substr(a, b - a + 1);
}

static std::wstring Lower(std::wstring s)
{
    std::transform(s.begin(), s.end(), s.begin(),
        [](wchar_t c) { return (wchar_t)towlower(c); });
    return s;
}

static std::string WideToAscii(const std::wstring& w)
{
    std::string s;
    for (wchar_t c : w) s.push_back(c < 128 ? (char)c : '?');
    return s;
}

static std::wstring AsciiToWide(const std::string& s)
{
    std::wstring w;
    for (unsigned char c : s) w.push_back((wchar_t)c);
    return w;
}

static std::string TrimA(const std::string& s)
{
    size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return "";
    size_t b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}

static bool IsAsciiDomain(const std::wstring& d)
{
    if (d.empty() || d.size() > 253) return false;
    for (wchar_t c : d) {
        if (c >= 128) return false;
        if (!isalnum((unsigned char)c) && c != L'.' && c != L'-' && c != L'_' && c != L'*')
            return false;
    }
    return true;
}

static std::wstring GetExeDir()
{
    wchar_t buf[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, buf, MAX_PATH);
    std::wstring p(buf);
    size_t pos = p.find_last_of(L"\\/");
    if (pos != std::wstring::npos) p.resize(pos + 1);
    return p;
}

static std::wstring GetRulesPath() { return GetExeDir() + L"rules.txt"; }
static std::wstring GetHostsBakPath() { return GetExeDir() + L"hosts_original.bak"; }
static std::wstring GetHostsFlagPath() { return GetExeDir() + L"hosts_active.flag"; }
static std::wstring GetThemePath() { return GetExeDir() + L"theme.ini"; }

static std::wstring GetHostsPath()
{
    wchar_t root[MAX_PATH] = {};
    GetEnvironmentVariableW(L"SystemRoot", root, MAX_PATH);
    if (!root[0]) wcscpy_s(root, L"C:\\Windows");
    return std::wstring(root) + L"\\System32\\drivers\\etc\\hosts";
}

static bool ReadFileBytes(const std::wstring& path, std::string& out)
{
    FILE* fp = nullptr;
    if (_wfopen_s(&fp, path.c_str(), L"rb") != 0 || !fp) return false;
    out.clear();
    char buf[4096];
    size_t n = 0;
    while ((n = fread(buf, 1, sizeof(buf), fp)) > 0) out.append(buf, n);
    fclose(fp);
    return true;
}

static bool WriteFileBytes(const std::wstring& path, const std::string& data)
{
    FILE* fp = nullptr;
    if (_wfopen_s(&fp, path.c_str(), L"wb") != 0 || !fp) return false;
    bool ok = (data.empty() || fwrite(data.data(), 1, data.size(), fp) == data.size());
    fclose(fp);
    return ok;
}

// ---------------------- 主题切换 ----------------------
static void LoadTheme()
{
    std::string s;
    if (ReadFileBytes(GetThemePath(), s) && TrimA(s) == "dark") g_theme = 1;
    else g_theme = 0; // 默认浅色
    g_th = g_theme ? THEME_DARK : THEME_LIGHT;
}

static void SaveTheme()
{
    WriteFileBytes(GetThemePath(), g_theme ? "dark" : "light");
}

static void ApplyTheme(HWND hwnd)
{
    g_th = g_theme ? THEME_DARK : THEME_LIGHT;
    if (g_hBgBrush) DeleteObject(g_hBgBrush);
    if (g_hCardBrush) DeleteObject(g_hCardBrush);
    g_hBgBrush = CreateSolidBrush(CLR_BG);
    g_hCardBrush = CreateSolidBrush(CLR_CARD);
    BOOL dark = g_theme ? TRUE : FALSE;
    DwmSetWindowAttribute(hwnd, 20, &dark, sizeof(dark));
    if (HWND btn = GetDlgItem(hwnd, IDC_BTN_THEME))
        SetWindowTextW(btn, g_theme ? L"浅色模式" : L"深色模式");
    RedrawWindow(hwnd, nullptr, nullptr, RDW_INVALIDATE | RDW_ALLCHILDREN);
}

// ---------------------- 规则读写 ----------------------
// 与 Steam++（Watt Toolkit）GitHub 加速项目一致的域名集合：
// 站点 / API / 静态资源 / Raw / Releases / Avatars / Gist / Pages / Dev
static std::vector<Rule> DefaultRules()
{
    const wchar_t* domains[] = {
        L"github.com",
        L"www.github.com",
        L"api.github.com",
        L"codeload.github.com",
        L"github.dev",
        L"github.githubassets.com",
        L"githubassets.com",
        L"raw.githubusercontent.com",
        L"objects.githubusercontent.com",
        L"release-assets.githubusercontent.com",
        L"github-registry-files.githubusercontent.com",
        L"pkg-containers.githubusercontent.com",
        L"gist.githubusercontent.com",
        L"githubusercontent.com",
        L"gist.github.com",
        L"github.io",
        L"avatars.githubusercontent.com",
        L"avatars0.githubusercontent.com",
        L"avatars1.githubusercontent.com",
        L"avatars2.githubusercontent.com",
        L"avatars3.githubusercontent.com",
        L"user-images.githubusercontent.com",
        L"private-user-images.githubusercontent.com",
        L"media.githubusercontent.com",
        L"cam.githubusercontent.com",
        L"cloud.githubusercontent.com",
        L"desktop.githubusercontent.com",
        L"education.github.com",
        L"uploads.github.com",
        L"huggingface.co"
    };
    std::vector<Rule> v;
    for (const wchar_t* d : domains) v.push_back({ true, d, L"auto" });
    return v;
}

static bool SaveRules()
{
    FILE* fp = nullptr;
    if (_wfopen_s(&fp, GetRulesPath().c_str(), L"w, ccs=UTF-8") != 0 || !fp)
        return false;
    fwprintf(fp, L"# GitHub 加速规则表\n");
    fwprintf(fp, L"# 每行格式：on/off  域名  auto  或  proxy=IP:端口\n");
    fwprintf(fp, L"# 支持 *.example.com 通配；改完在界面点“重载规则”，再点“启动加速”生效\n");
    for (const auto& r : g_rules)
        fwprintf(fp, L"%s %s %s\n", r.enabled ? L"on" : L"off",
                 r.domain.c_str(), r.mode.c_str());
    fclose(fp);
    return true;
}

static void LoadRules()
{
    FILE* fp = nullptr;
    if (_wfopen_s(&fp, GetRulesPath().c_str(), L"r, ccs=UTF-8") != 0 || !fp) {
        g_rules = DefaultRules();
        SaveRules();
        return;
    }
    std::vector<Rule> parsed;
    wchar_t line[512] = {};
    while (fgetws(line, 512, fp)) {
        std::wstring s = Trim(line);
        if (!s.empty() && s[0] == L'\xFEFF') s.erase(0, 1);
        s = Trim(s);
        if (s.empty() || s[0] == L'#') continue;
        std::wistringstream iss(s);
        std::wstring flag, domain, rest;
        iss >> flag >> domain;
        if (domain.empty()) continue;
        std::getline(iss, rest);
        std::wstring mode = Lower(Trim(rest));
        if (mode.empty()) mode = L"auto";
        Rule r;
        r.enabled = (Lower(flag) != L"off" && Lower(flag) != L"0");
        r.domain  = Lower(domain);
        r.mode    = mode;
        parsed.push_back(r);
    }
    fclose(fp);
    g_rules = parsed.empty() ? DefaultRules() : parsed;
    // 旧版 rules.txt 会遮蔽新增的默认域名（例如 github.githubassets.com），
    // 这里把缺失的默认项自动并入并回写，避免页面脚本/样式/头像直连被墙
    bool merged = false;
    for (const auto& d : DefaultRules()) {
        bool exists = false;
        for (const auto& r : g_rules) if (r.domain == d.domain) { exists = true; break; }
        if (!exists) { g_rules.push_back(d); merged = true; }
    }
    if (merged && !parsed.empty()) SaveRules();
    g_listSel = std::max(0, std::min(g_listSel, (int)g_rules.size() - 1));
    g_listScroll = 0;
}

static void SyncProxyRules()
{
    EnterCriticalSection(&g_ruleCs);
    g_proxyRules = g_rules;
    LeaveCriticalSection(&g_ruleCs);
}

static bool MatchDomain(const std::wstring& pattern, const std::wstring& host)
{
    if (pattern.empty()) return false;
    if (pattern.size() > 2 && pattern[0] == L'*' && pattern[1] == L'.') {
        std::wstring suffix = pattern.substr(1);
        return host.size() > suffix.size() &&
               host.compare(host.size() - suffix.size(), suffix.size(), suffix) == 0;
    }
    return pattern == host;
}

static bool GetRuleMode(const std::wstring& host, std::wstring& modeOut)
{
    bool found = false;
    int bestLen = -1;
    EnterCriticalSection(&g_ruleCs);
    for (const auto& r : g_proxyRules) {
        if (!r.enabled) continue;
        if (MatchDomain(r.domain, host) && (int)r.domain.size() > bestLen) {
            bestLen = (int)r.domain.size();
            modeOut = r.mode;
            found = true;
        }
    }
    LeaveCriticalSection(&g_ruleCs);
    return found;
}

// ---------------------- 日志与提示 ----------------------
struct LogMsg { std::wstring text; bool isError; };

static void PostLog(const std::wstring& text, bool isError = false)
{
    if (g_hMainHwnd)
        PostMessageW(g_hMainHwnd, WM_APP_LOG, isError ? 1 : 0,
            (LPARAM)new LogMsg{ text, isError });
}

static void SetLog(const std::wstring& text, bool isError = false)
{
    g_lastLog = text;
    g_logError = isError;
    if (g_hMainHwnd)
        InvalidateRect(g_hMainHwnd, g_tab == 0 ? &g_L.logCard : &g_L.summary, FALSE);
}

static std::wstring FriendlyName(const std::wstring& domain)
{
    static const std::pair<const wchar_t*, const wchar_t*> names[] = {
        { L"github.com", L"GitHub 网站" },
        { L"api.github.com", L"GitHub Api" },
        { L"codeload.github.com", L"GitHub Codeload" },
        { L"github.dev", L"GitHub Dev" },
        { L"github.githubassets.com", L"GitHub Assets" },
        { L"raw.githubusercontent.com", L"GitHub Raw" },
        { L"objects.githubusercontent.com", L"GitHub Objects" },
        { L"release-assets.githubusercontent.com", L"GitHub Releases" },
        { L"githubusercontent.com", L"GitHub UserContent" },
        { L"gist.github.com", L"GitHub Gist" },
        { L"github.io", L"GitHub Pages" },
        { L"avatars.githubusercontent.com", L"GitHub Avatars" },
        { L"user-images.githubusercontent.com", L"GitHub Images" },
        { L"education.github.com", L"GitHub Education" },
        { L"uploads.github.com", L"GitHub Uploads" },
        { L"huggingface.co", L"HuggingFace Beta" }
    };
    for (const auto& kv : names)
        if (domain == kv.first) return kv.second;
    return domain;
}

static void RebuildDiagItems()
{
    // 规则表变了：作废在途检测，避免结果对不上新列表或把“检测中”卡死
    g_diagGen.fetch_add(1);
    g_diagQueue.store(0x3fffffff);
    g_diagRunning.store(false);
    EnterCriticalSection(&g_diagCs);
    g_diag.clear();
    for (const auto& r : g_rules) {
        if (!r.enabled) continue;
        if (r.domain.size() > 2 && r.domain[0] == L'*') continue;
        DiagItem it;
        it.name = FriendlyName(r.domain);
        it.domain = r.domain;
        g_diag.push_back(it);
    }
    LeaveCriticalSection(&g_diagCs);
    g_diagScroll = 0;
    if (g_hDiagList) InvalidateRect(g_hDiagList, nullptr, FALSE);
}

static void UpdateStatus()
{
    bool running = g_accelRun.load();
    if (g_hBtnStart)
        SetWindowTextW(g_hBtnStart, running ? L"停止加速" : L"启动加速");
    if (running != g_lastRunning) {
        g_lastRunning = running;
        wcscpy_s(g_nid.szTip, running
            ? L"GitHub 加速 · hosts + 443 运行中" : L"GitHub 加速 · 已停止");
        Shell_NotifyIconW(NIM_MODIFY, &g_nid);
        if (g_hBtnStart) InvalidateRect(g_hBtnStart, nullptr, FALSE);
        if (g_hMainHwnd) InvalidateRect(g_hMainHwnd, nullptr, FALSE);
    }
}

static void RefreshList()
{
    SyncProxyRules();
    RebuildDiagItems();
    InvalidateRect(g_hRuleList, nullptr, FALSE);
    UpdateStatus();
}

// ---------------------- 网络内核：Winsock 基础 ----------------------
static bool SendAll(SOCKET s, const char* buf, int len, int timeoutMs)
{
    int sent = 0;
    while (sent < len) {
        fd_set w; FD_ZERO(&w); FD_SET(s, &w);
        timeval tv = { timeoutMs / 1000, (timeoutMs % 1000) * 1000 };
        if (select(0, nullptr, &w, nullptr, &tv) <= 0) return false;
        int n = send(s, buf + sent, len - sent, 0);
        if (n <= 0) {
            if (n < 0 && WSAGetLastError() == WSAEWOULDBLOCK) continue;
            return false;
        }
        sent += n;
    }
    return true;
}

static bool SendLiteral(SOCKET s, const char* text, int timeoutMs = 5000)
{
    return SendAll(s, text, (int)strlen(text), timeoutMs);
}

static bool IsIpLiteral(const std::string& host)
{
    IN_ADDR a; IN6_ADDR a6;
    return inet_pton(AF_INET, host.c_str(), &a) == 1 ||
           inet_pton(AF_INET6, host.c_str(), &a6) == 1;
}

static bool IsLoopbackIp(const std::string& ip)
{
    return ip.compare(0, 3, "127") == 0 || ip == "::1" || ip == "0.0.0.0";
}

static SOCKET ConnectIp(const std::string& ip, const std::string& port, int timeoutMs)
{
    ADDRINFOW hints = {};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    ADDRINFOW* res = nullptr;
    if (GetAddrInfoW(AsciiToWide(ip).c_str(), AsciiToWide(port).c_str(), &hints, &res) != 0 || !res)
        return INVALID_SOCKET;
    SOCKET s = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (s == INVALID_SOCKET) { FreeAddrInfoW(res); return INVALID_SOCKET; }
    u_long nb = 1;
    ioctlsocket(s, FIONBIO, &nb);
    int rc = connect(s, res->ai_addr, (int)res->ai_addrlen);
    if (rc == SOCKET_ERROR) {
        int err = WSAGetLastError();
        if (err != WSAEWOULDBLOCK && err != WSAEINPROGRESS) {
            closesocket(s); FreeAddrInfoW(res); return INVALID_SOCKET;
        }
        fd_set w; FD_ZERO(&w); FD_SET(s, &w);
        timeval tv = { timeoutMs / 1000, (timeoutMs % 1000) * 1000 };
        if (select(0, nullptr, &w, nullptr, &tv) <= 0) {
            closesocket(s); FreeAddrInfoW(res); return INVALID_SOCKET;
        }
        int soErr = 0, len = sizeof(soErr);
        getsockopt(s, SOL_SOCKET, SO_ERROR, (char*)&soErr, &len);
        if (soErr != 0) { closesocket(s); FreeAddrInfoW(res); return INVALID_SOCKET; }
    }
    FreeAddrInfoW(res);
    u_long nb0 = 0;
    ioctlsocket(s, FIONBIO, &nb0);
    return s;
}

// ---------------------- 多 DoH 源解析 + TLS 证书校验择优 ----------------------
static bool IsPublicIpv4(const std::string& ip)
{
    IN_ADDR a = {};
    if (inet_pton(AF_INET, ip.c_str(), &a) != 1) return false;
    unsigned char b[4];
    memcpy(b, &a.S_un.S_addr, 4);
    if (b[0] == 0 || b[0] == 10 || b[0] == 127 || b[0] >= 224) return false;
    if (b[0] == 169 && b[1] == 254) return false;
    if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return false;
    if (b[0] == 192 && b[1] == 168) return false;
    return true;
}

// Fastly 185.199.108.0/22 是 GitHub 静态资源池（raw / github.io / assets），
// 它给 github.com 主站返回 "Fastly error: unknown domain"，主站系域名必须排除该网段
static bool IsCandidatePlausible(const std::string& host, const std::string& ip)
{
    if (!IsPublicIpv4(ip)) return false;
    bool fastlyStatic = (ip.compare(0, 12, "185.199.108.") == 0 ||
                         ip.compare(0, 12, "185.199.109.") == 0 ||
                         ip.compare(0, 12, "185.199.110.") == 0 ||
                         ip.compare(0, 12, "185.199.111.") == 0);
    if (fastlyStatic) {
        // 注意后缀 ".github.com" 共 11 个字符，不能用 10
        if (host == "github.com" || host == "github.dev" ||
            (host.size() > 11 && host.compare(host.size() - 11, 11, ".github.com") == 0))
            return false;
    }
    return true;
}
struct DnsCacheEntry {
    std::vector<std::string> ips;
    std::vector<std::string> badIps;
    std::string bestIp;
    int bestTlsMs = -1;
    DWORD updatedAt = 0;
    DWORD bestAt = 0;
};
static std::map<std::string, DnsCacheEntry> g_dnsCache;
static std::wstring g_bestDoh = L"doh.pub";
static const DWORD DNS_TTL_MS = 10 * 60 * 1000;

static void ClearDnsCache()
{
    EnterCriticalSection(&g_dnsCs);
    g_dnsCache.clear();
    LeaveCriticalSection(&g_dnsCs);
    PostLog(L"已清空 DoH / IP 择优缓存，下次连接将重新探测");
}

// DoH 查询：直连不走系统代理，避免递归与 hosts 干扰
static std::vector<std::string> ResolveDoH(const std::string& host, const std::wstring& endpoint)
{
    std::vector<std::string> ips;
    HINTERNET s = WinHttpOpen(L"GitHubAccel/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY,
        nullptr, nullptr, 0);
    if (!s) return ips;
    WinHttpSetTimeouts(s, 1200, 1200, 1500, 1500);
    HINTERNET c = WinHttpConnect(s, endpoint.c_str(), INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (!c) { WinHttpCloseHandle(s); return ips; }
    std::wstring path = AsciiToWide("/resolve?name=" + host + "&type=A");
    HINTERNET r = WinHttpOpenRequest(c, L"GET", path.c_str(), nullptr,
        nullptr, nullptr, WINHTTP_FLAG_SECURE);
    if (r && WinHttpSendRequest(r, nullptr, 0, nullptr, 0, 0, 0) &&
        WinHttpReceiveResponse(r, nullptr)) {
        std::string resp;
        char buf[4096];
        DWORD n = 0;
        while (WinHttpReadData(r, buf, sizeof(buf), &n) && n > 0)
            resp.append(buf, n);
        // 只读取 Answer 中 type=1(A 记录) 的 data，避免 CNAME 等干扰
        size_t p = resp.find("\"Answer\"");
        if (p != std::string::npos) {
            while ((p = resp.find('{', p)) != std::string::npos) {
                size_t end = resp.find('}', p);
                if (end == std::string::npos) break;
                std::string obj = resp.substr(p, end - p + 1);
                bool isA = (obj.find("\"type\":1") != std::string::npos ||
                            obj.find("\"type\": 1") != std::string::npos);
                if (isA) {
                    size_t d = obj.find("\"data\"");
                    if (d != std::string::npos) {
                        size_t colon = obj.find(':', d + 6);
                        size_t q1 = colon == std::string::npos ? std::string::npos : obj.find('"', colon + 1);
                        size_t q2 = q1 == std::string::npos ? std::string::npos : obj.find('"', q1 + 1);
                        if (q1 != std::string::npos && q2 != std::string::npos) {
                            std::string val = obj.substr(q1 + 1, q2 - q1 - 1);
                            IN_ADDR a;
                            if (inet_pton(AF_INET, val.c_str(), &a) == 1 &&
                                IsCandidatePlausible(host, val) &&
                                std::find(ips.begin(), ips.end(), val) == ips.end())
                                ips.push_back(val);
                        }
                    }
                }
                p = end + 1;
            }
        }
    }
    if (r) WinHttpCloseHandle(r);
    WinHttpCloseHandle(c);
    WinHttpCloseHandle(s);
    return ips;
}

// DoH 解析候选 IP（过滤回环，防止 hosts 造成死循环）。
// 对齐 Steam++ DomainResolver / DnsAnalysisServiceImpl 的多 DNS 源兜底：
//   - 并行查询所有 DoH 源并合并去重（首选服务器结果排前）。
//     单一 DoH 可能只返回失效/被污染的 IP（实测 alidns 曾只回 57.155.223.240，
//     全源只取首个命中的话整域名会不可达），多源合并才能互相兜底
//   - 全部失败时才退回系统 DNS 兜底；再失败则沿用旧缓存，避免断网瞬间整个域名不可用
static std::vector<std::string> ResolveCandidates(const std::string& host)
{
    DWORD now = GetTickCount();
    EnterCriticalSection(&g_dnsCs);
    auto it = g_dnsCache.find(host);
    if (it != g_dnsCache.end() && now - it->second.updatedAt < DNS_TTL_MS &&
        !it->second.ips.empty()) {
        std::vector<std::string> v = it->second.ips;
        LeaveCriticalSection(&g_dnsCs);
        return v;
    }
    std::wstring preferredDoh = g_bestDoh;
    LeaveCriticalSection(&g_dnsCs);

    // 首选服务器排第一，其余作为依次回退（去重）
    std::vector<std::wstring> eps;
    eps.push_back(preferredDoh);
    for (const wchar_t* ep : { L"doh.pub", L"dns.alidns.com", L"doh.360.cn" })
        if (preferredDoh != ep) eps.push_back(ep);

    // 并行向所有 DoH 源发起查询，再按优先级合并候选
    std::vector<std::vector<std::string>> parts(eps.size());
    {
        std::vector<std::thread> ths;
        ths.reserve(eps.size());
        for (size_t i = 0; i < eps.size(); ++i)
            ths.emplace_back([&, i] { parts[i] = ResolveDoH(host, eps[i]); });
        for (auto& t : ths) t.join();
    }
    std::vector<std::string> candidates;
    std::wstring usedEp;
    for (size_t i = 0; i < eps.size(); ++i) {
        if (parts[i].empty()) continue;
        if (usedEp.empty()) usedEp = eps[i];
        for (const auto& ip : parts[i])
            if (std::find(candidates.begin(), candidates.end(), ip) == candidates.end())
                candidates.push_back(ip);
    }
    // 系统 DNS 仅在 DoH 全部失败时兜底；正常情况绝不混入，防止 hosts/Steam++ DNS 拦截污染候选 IP
    if (candidates.empty()) {
        ADDRINFOW hints = {};
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        ADDRINFOW* res = nullptr;
        if (GetAddrInfoW(AsciiToWide(host).c_str(), L"443", &hints, &res) == 0 && res) {
            for (ADDRINFOW* p = res; p && candidates.size() < 12; p = p->ai_next) {
                sockaddr_in* sin = (sockaddr_in*)p->ai_addr;
                char ip[64] = {};
                inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip));
                std::string s(ip);
                if (!IsCandidatePlausible(host, s)) continue;
                if (std::find(candidates.begin(), candidates.end(), s) == candidates.end())
                    candidates.push_back(s);
            }
            FreeAddrInfoW(res);
        }
    }
    EnterCriticalSection(&g_dnsCs);
    if (!usedEp.empty()) g_bestDoh = usedEp;
    DnsCacheEntry& e = g_dnsCache[host];
    if (candidates.empty()) {
        // 解析失败：保留旧 IP 列表与最优 IP 继续用（网络恢复后下次再刷新）
        std::vector<std::string> stale = e.ips;
        LeaveCriticalSection(&g_dnsCs);
        return stale;
    }
    // 已选定的最优 IP 只要还出现在新结果里就不换，避免每次刷新解析都切 IP
    if (!e.bestIp.empty() &&
        std::find(candidates.begin(), candidates.end(), e.bestIp) == candidates.end()) {
        e.bestIp.clear();
        e.bestAt = 0;
    }
    e.ips = candidates;
    e.updatedAt = GetTickCount();
    e.badIps.clear();   // 新解析结果清空“坏 IP”标记，给每个候选重新机会
    LeaveCriticalSection(&g_dnsCs);
    return candidates;
}

// 构造最小 TLS 1.2 ClientHello（含 SNI / ECDHE 套件），仅用于握手探测
static std::vector<unsigned char> BuildClientHello(const std::string& host)
{
    std::vector<unsigned char> body;
    body.push_back(0x03); body.push_back(0x03);
    DWORD tick = GetTickCount();
    for (int i = 0; i < 32; ++i)
        body.push_back((unsigned char)((i * 7 + tick) & 0xff));
    body.push_back(0x00); // session_id length
    const unsigned char ciphers[] = {
        0xC0,0x2F, 0xC0,0x30, 0xC0,0x2B, 0x00,0x9E, 0x00,0x2F
    };
    body.push_back(0x00); body.push_back((unsigned char)sizeof(ciphers));
    body.insert(body.end(), ciphers, ciphers + sizeof(ciphers));
    body.push_back(0x01); body.push_back(0x00);

    std::vector<unsigned char> exts;
    if (!host.empty() && host.size() <= 255) {
        std::vector<unsigned char> sni;
        sni.push_back(0x00);
        sni.push_back((unsigned char)(host.size() + 3));
        sni.push_back(0x00);
        sni.push_back((unsigned char)(host.size() >> 8));
        sni.push_back((unsigned char)(host.size() & 0xff));
        sni.insert(sni.end(), host.begin(), host.end());
        exts.push_back(0x00); exts.push_back(0x00);
        exts.push_back((unsigned char)(sni.size() >> 8));
        exts.push_back((unsigned char)(sni.size() & 0xff));
        exts.insert(exts.end(), sni.begin(), sni.end());
    }
    const unsigned char groups[] = { 0x00,0x04, 0x00,0x1d, 0x00,0x17 };
    exts.push_back(0x00); exts.push_back(0x0a);
    exts.push_back(0x00); exts.push_back((unsigned char)sizeof(groups));
    exts.insert(exts.end(), groups, groups + sizeof(groups));
    const unsigned char pts[] = { 0x01, 0x00 };
    exts.push_back(0x00); exts.push_back(0x0b);
    exts.push_back(0x00); exts.push_back((unsigned char)sizeof(pts));
    exts.insert(exts.end(), pts, pts + sizeof(pts));
    const unsigned char sigs[] = { 0x00,0x06, 0x04,0x03, 0x08,0x04, 0x04,0x01 };
    exts.push_back(0x00); exts.push_back(0x0d);
    exts.push_back(0x00); exts.push_back((unsigned char)sizeof(sigs));
    exts.insert(exts.end(), sigs, sigs + sizeof(sigs));

    body.push_back((unsigned char)(exts.size() >> 8));
    body.push_back((unsigned char)(exts.size() & 0xff));
    body.insert(body.end(), exts.begin(), exts.end());

    std::vector<unsigned char> hs;
    hs.push_back(0x01);
    hs.push_back((unsigned char)((body.size() >> 16) & 0xff));
    hs.push_back((unsigned char)((body.size() >> 8) & 0xff));
    hs.push_back((unsigned char)(body.size() & 0xff));
    hs.insert(hs.end(), body.begin(), body.end());

    std::vector<unsigned char> out;
    out.push_back(0x16); out.push_back(0x03); out.push_back(0x01);
    out.push_back((unsigned char)(hs.size() >> 8));
    out.push_back((unsigned char)(hs.size() & 0xff));
    out.insert(out.end(), hs.begin(), hs.end());
    return out;
}

// 证书域名匹配（支持 *.example.com 单级通配）
static bool DnsNameMatches(const std::wstring& pattern, const std::string& host)
{
    std::wstring h = Lower(AsciiToWide(host));
    std::wstring p = Lower(pattern);
    if (p.empty() || h.empty()) return false;
    if (p == h) return true;
    if (p.size() > 2 && p[0] == L'*' && p[1] == L'.') {
        std::wstring suffix = p.substr(1);
        if (h.size() <= suffix.size()) return false;
        if (h.compare(h.size() - suffix.size(), suffix.size(), suffix) != 0) return false;
        return h.substr(0, h.size() - suffix.size()).find(L'.') == std::wstring::npos;
    }
    return false;
}

static bool CertCoversHost(const unsigned char* der, int derLen, const std::string& host)
{
    PCCERT_CONTEXT cert = CertCreateCertificateContext(X509_ASN_ENCODING, der, (DWORD)derLen);
    if (!cert) return false;
    bool ok = false;
    DWORD flags = CERT_NAME_DNS_TYPE | CERT_NAME_SEARCH_ALL_NAMES_FLAG;
    DWORD sz = CertGetNameStringW(cert, flags, 0, nullptr, nullptr, 0);
    if (sz > 1) {
        std::vector<wchar_t> buf(sz + 4, 0);
        CertGetNameStringW(cert, flags, 0, nullptr, buf.data(), sz);
        for (const wchar_t* p = buf.data(); *p; p += wcslen(p) + 1) {
            if (DnsNameMatches(p, host)) { ok = true; break; }
        }
    }
    if (!ok) {
        wchar_t cn[256] = {};
        if (CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, cn, 256) > 1)
            ok = DnsNameMatches(cn, host);
    }
    CertFreeCertificateContext(cert);
    return ok;
}

// 读取 TLS 1.2 握手中的 Certificate 消息并校验 SAN/CN 是否覆盖目标域名
// 关键：Fastly 等共享 IP 会对任意 SNI 完成握手，但之后返回 "unknown domain"，
//       只有校验证书域名才能把这类错配 IP 彻底剔除
static bool TlsCertMatches(SOCKET s, const std::string& host, int timeoutMs)
{
    std::vector<unsigned char> hs;
    DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < (DWORD)timeoutMs && hs.size() < 32768) {
        int left = timeoutMs - (int)(GetTickCount() - t0);
        if (left <= 0) return false;
        fd_set rf; FD_ZERO(&rf); FD_SET(s, &rf);
        timeval tv = { left / 1000, (left % 1000) * 1000 };
        if (select(0, &rf, nullptr, nullptr, &tv) <= 0) return false;
        unsigned char hdr[5] = {};
        if (recv(s, (char*)hdr, 5, 0) != 5) return false;
        if (hdr[0] != 0x16 || hdr[1] != 0x03) return false; // Alert / 非握手记录一律拒绝
        int recLen = (hdr[3] << 8) | hdr[4];
        if (recLen <= 0 || recLen > 16384) return false;
        std::vector<unsigned char> rec(recLen);
        int got = 0;
        while (got < recLen) {
            int n = recv(s, (char*)rec.data() + got, recLen - got, 0);
            if (n <= 0) return false;
            got += n;
        }
        hs.insert(hs.end(), rec.begin(), rec.end());
        size_t p = 0;
        while (p + 4 <= hs.size()) {
            unsigned char type = hs[p];
            int len = (hs[p + 1] << 16) | (hs[p + 2] << 8) | hs[p + 3];
            if (p + 4 + (size_t)len > hs.size()) break;
            if (type == 0x0b) { // Certificate
                const unsigned char* q = hs.data() + p + 4;
                if (len < 6) return false;
                int listLen = (q[0] << 16) | (q[1] << 8) | q[2];
                if (listLen + 3 > len) return false;
                int certLen = (q[3] << 16) | (q[4] << 8) | q[5];
                if (certLen <= 0 || 6 + certLen > len) return false;
                return CertCoversHost(q + 6, certLen, host);
            }
            p += 4 + len;
        }
    }
    return false;
}

// 返回 TLS 证书校验通过后的握手延迟(ms)；-1 表示阻断、超时或证书域名不匹配
static int ProbeTls(const std::string& ip, const std::string& host, const std::string& port, int timeoutMs)
{
    DWORD t0 = GetTickCount();
    SOCKET s = ConnectIp(ip, port, timeoutMs);
    if (s == INVALID_SOCKET) return -1;
    std::vector<unsigned char> hello = BuildClientHello(host);
    int ms = -1;
    if (SendAll(s, (const char*)hello.data(), (int)hello.size(), timeoutMs) &&
        TlsCertMatches(s, host, timeoutMs))
        ms = std::max(1, (int)(GetTickCount() - t0));
    closesocket(s);
    return ms;
}

// 识别“坏节点”：TLS 握手与证书都正常，但对本域名一律返回 400 Bad request
// （GitHub 的 “Whoa there! You have sent an invalid request” 页面）。这类节点
// （实测如 20.200.245.245 对 github.com、20.205.243.161 对 gist.github.com）混在
// DNS 解析结果里，仅验证 ServerHello 无法排除，会导致浏览器整页报 “请停一下！”。
// 做法：直接用候选 IP 建 HTTPS 连接（忽略证书错误），带 Host 头 GET /，
// 命中该页面即判为坏节点。结果按 host|ip 缓存：好节点 10 分钟、坏节点 30 分钟。
static std::map<std::string, std::pair<bool, DWORD>> g_ipVerdict;

static bool IpIsPoison(const std::string& host, const std::string& ip)
{
    std::string key = host + "|" + ip;
    DWORD now = GetTickCount();
    EnterCriticalSection(&g_dnsCs);
    auto it = g_ipVerdict.find(key);
    if (it != g_ipVerdict.end()) {
        DWORD ttl = it->second.first ? 30 * 60 * 1000 : 2 * 60 * 1000;
        if (now - it->second.second < ttl) {
            bool r = it->second.first;
            LeaveCriticalSection(&g_dnsCs);
            return r;
        }
    }
    LeaveCriticalSection(&g_dnsCs);

    bool poison = false;
    HINTERNET s = WinHttpOpen(L"GitHubAccel-Probe/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY,
                              WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (s) {
        // 复检只为尽快抓到 400 坏节点页：超时宁可放行也不拖慢首包（否则首屏每个域名多等数秒）
        WinHttpSetTimeouts(s, 600, 1000, 1000, 1500);
        HINTERNET c = WinHttpConnect(s, AsciiToWide(ip).c_str(), INTERNET_DEFAULT_HTTPS_PORT, 0);
        if (c) {
            HINTERNET r = WinHttpOpenRequest(c, L"GET", L"/", nullptr, WINHTTP_NO_REFERER,
                                             WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
            if (r) {
                DWORD flags = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_CN_INVALID |
                              SECURITY_FLAG_IGNORE_CERT_DATE_INVALID | SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;
                WinHttpSetOption(r, WINHTTP_OPTION_SECURITY_FLAGS, &flags, sizeof(flags));
                DWORD dis = WINHTTP_DISABLE_REDIRECTS;
                WinHttpSetOption(r, WINHTTP_OPTION_DISABLE_FEATURE, &dis, sizeof(dis));
                std::wstring hdr = L"Host: " + AsciiToWide(host);
                WinHttpAddRequestHeaders(r, hdr.c_str(), (DWORD)-1L,
                                         WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE);
                if (WinHttpSendRequest(r, WINHTTP_NO_ADDITIONAL_HEADERS, 0, nullptr, 0, 0, 0) &&
                    WinHttpReceiveResponse(r, nullptr)) {
                    DWORD status = 0, sz = sizeof(status);
                    WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                        WINHTTP_HEADER_NAME_BY_INDEX, &status, &sz, WINHTTP_NO_HEADER_INDEX);
                    if (status == 400 || status == 500) {
                        std::string body;
                        char buf[2048];
                        DWORD n = 0;
                        while (body.size() < 8192 && WinHttpReadData(r, buf, sizeof(buf), &n) && n > 0)
                            body.append(buf, n);
                        for (auto& ch : body) ch = (char)tolower((unsigned char)ch);
                        // 400 + "you have sent an invalid request"：GitHub 坏节点“请停一下”页
                        // 500 + "fastly error: unknown domain"：Fastly 错配节点（证书通用但不服务该域名）
                        if (body.find("you have sent an invalid request") != std::string::npos ||
                            body.find("fastly error: unknown domain") != std::string::npos)
                            poison = true;
                    }
                }
                WinHttpCloseHandle(r);
            }
            WinHttpCloseHandle(c);
        }
        WinHttpCloseHandle(s);
    }
    EnterCriticalSection(&g_dnsCs);
    g_ipVerdict[key] = { poison, GetTickCount() };
    LeaveCriticalSection(&g_dnsCs);
    return poison;
}

// 探测上下文由 shared_ptr 托管：即便主线程等待超时提前返回，
// 仍在跑的探测线程也不会访问已析构的 std::string（根治异步 use-after-free 崩溃）
struct ProbeCtx {
    std::string ip, host, port;
    volatile LONG done = 0;
    int ms = -1;
};
static DWORD WINAPI ProbeThread(LPVOID p)
{
    std::unique_ptr<std::shared_ptr<ProbeCtx>> holder(static_cast<std::shared_ptr<ProbeCtx>*>(p));
    std::shared_ptr<ProbeCtx> c = *holder;
    holder.reset();
    int ms = ProbeTls(c->ip, c->host, c->port, 1500);
    // 能握手但 HTTP 层返回 400 Bad request 的坏节点，不参与“最佳 IP”排序
    if (ms > 0 && IpIsPoison(c->host, c->ip)) ms = -1;
    c->ms = ms;
    InterlockedExchange(&c->done, 1);
    return 0;
}

static void MarkBadIp(const std::string& host, const std::string& ip)
{
    if (ip.empty()) return;
    EnterCriticalSection(&g_dnsCs);
    auto& e = g_dnsCache[host];
    if (std::find(e.badIps.begin(), e.badIps.end(), ip) == e.badIps.end())
        e.badIps.push_back(ip);
    if (e.bestIp == ip) { e.bestIp.clear(); e.bestAt = 0; }
    LeaveCriticalSection(&g_dnsCs);
}

// 某个 IP 实际连接成功：从“坏 IP”里移除（网络波动造成的误判自动恢复）
static void MarkGoodIp(const std::string& host, const std::string& ip)
{
    EnterCriticalSection(&g_dnsCs);
    auto it = g_dnsCache.find(host);
    if (it != g_dnsCache.end()) {
        auto& b = it->second.badIps;
        b.erase(std::remove(b.begin(), b.end(), ip), b.end());
    }
    LeaveCriticalSection(&g_dnsCs);
}

// 并发 TLS 探测，按握手延迟升序返回可达 IP；并更新缓存中的最佳 IP
// （保留给“刷新缓存”后的预热的可选调用；连接与检测主路径不再依赖它）
[[maybe_unused]] static std::vector<std::string> PickBestIps(const std::string& host, const std::string& port)
{
    std::vector<std::string> cands = ResolveCandidates(host);
    if (cands.empty()) return cands;
    EnterCriticalSection(&g_dnsCs);
    std::vector<std::string> bads = g_dnsCache[host].badIps;
    LeaveCriticalSection(&g_dnsCs);

    std::vector<std::string> pool;
    for (const auto& ip : cands)
        if (IsCandidatePlausible(host, ip) &&
            std::find(bads.begin(), bads.end(), ip) == bads.end()) pool.push_back(ip);
    if (pool.empty()) pool = cands;

    size_t n = std::min<size_t>(pool.size(), 8);
    std::vector<std::shared_ptr<ProbeCtx>> ctx(n);
    std::vector<HANDLE> handles(n);
    for (size_t i = 0; i < n; ++i) {
        ctx[i] = std::make_shared<ProbeCtx>();
        ctx[i]->ip = pool[i]; ctx[i]->host = host; ctx[i]->port = port;
        handles[i] = CreateThread(nullptr, 0, ProbeThread,
            new std::shared_ptr<ProbeCtx>(ctx[i]), 0, nullptr);
        if (!handles[i]) InterlockedExchange(&ctx[i]->done, 1);
    }
    size_t realN = 0;
    for (size_t i = 0; i < n; ++i) if (handles[i]) ++realN;
    // 单次探测上限 1500ms + 坏节点 HTTP 复检；等待 4500ms，超时也只读取已 done 的项
    if (realN) WaitForMultipleObjects((DWORD)realN, handles.data(), TRUE, 4500);
    for (size_t i = 0; i < n; ++i) if (handles[i]) CloseHandle(handles[i]);

    std::vector<std::pair<int, std::string>> scored;
    for (size_t i = 0; i < n; ++i)
        if (InterlockedCompareExchange(&ctx[i]->done, 0, 0) && ctx[i]->ms > 0)
            scored.push_back({ ctx[i]->ms, ctx[i]->ip });
    std::sort(scored.begin(), scored.end());

    // 只返回证书域名校验通过的 IP；未通过的直接剔除，杜绝 Fastly "unknown domain" 错配
    std::vector<std::string> result;
    for (const auto& kv : scored) result.push_back(kv.second);

    EnterCriticalSection(&g_dnsCs);
    DnsCacheEntry& e = g_dnsCache[host];
    if (!scored.empty()) {
        e.bestIp = scored[0].second;
        e.bestTlsMs = scored[0].first;
        e.bestAt = GetTickCount();
    }
    LeaveCriticalSection(&g_dnsCs);
    // 探测只用于后台排序与检测页展示；失败时不再直接放弃域名，
    // 实际连接由 ConnectAndVerify 用客户端真实握手逐个候选尝试（见下）
    return result;
}

// 候选 IP 排序：缓存的最佳 IP 优先，其次 DoH 解析结果（或系统 DNS）
static std::vector<std::string> OrderedCandidates(const std::string& host, bool allowDoh)
{
    std::vector<std::string> out;
    std::string cachedIp;
    std::vector<std::string> bads;
    EnterCriticalSection(&g_dnsCs);
    auto it = g_dnsCache.find(host);
    if (it != g_dnsCache.end()) {
        bads = it->second.badIps;
        // 已选定的最优 IP 一直沿用（同 Steam++ 连接复用：不周期性重新择优），
        // 只有它真的连不上被 MarkBadIp 后才会换下一个
        if (!it->second.bestIp.empty())
            cachedIp = it->second.bestIp;
    }
    LeaveCriticalSection(&g_dnsCs);

    auto push = [&out, &host](const std::string& ip) {
        if (ip.empty() || !IsPublicIpv4(ip) || !IsCandidatePlausible(host, ip)) return;
        if (std::find(out.begin(), out.end(), ip) != out.end()) return;
        out.push_back(ip);
    };
    push(cachedIp);
    std::vector<std::string> all;
    if (allowDoh) {
        all = ResolveCandidates(host);
    } else {
        ADDRINFOW hints = {};
        hints.ai_family = AF_INET; hints.ai_socktype = SOCK_STREAM;
        ADDRINFOW* res = nullptr;
        if (GetAddrInfoW(AsciiToWide(host).c_str(), L"443", &hints, &res) == 0 && res) {
            for (ADDRINFOW* p = res; p; p = p->ai_next) {
                sockaddr_in* sin = (sockaddr_in*)p->ai_addr;
                char ip[64] = {};
                inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip));
                all.push_back(ip);
            }
            FreeAddrInfoW(res);
        }
    }
    for (const auto& ip : all)
        if (std::find(bads.begin(), bads.end(), ip) == bads.end()) push(ip);
    // 所有候选都被标记为坏：忽略坏标记，全部重试（应对网络瞬断）
    if (out.empty()) for (const auto& ip : all) push(ip);
    return out;
}

// 并发竞速连接（Happy Eyeballs 思路）：同时向所有候选 IP 发起 TCP/TLS 验证，
// 最先通过验证（收到 0x16 ServerHello 且非 400 坏节点）的获胜，其余立即关闭。
// 原因：GitHub/Fastly 的 A 记录里常混有被丢包的失效 IP，串行逐个尝试每个要等
// 3s 连接超时 + 4s 握手超时，浏览器页面资源早已超时失败；并发竞速后整体只需最快一路的耗时。
struct RaceSlot {
    std::string ip;
    SOCKET s = INVALID_SOCKET;
    int state = 0;          // 0=connecting 1=sending hello 2=waiting ServerHello 3=ready
    size_t sent = 0;
    DWORD deadline = 0;
    std::string prefix;
};

static SOCKET RaceConnect(const std::string& host, const std::string& port,
                          const std::vector<std::string>& cands, const std::string& hello,
                          std::string& prefixOut)
{
    prefixOut.clear();
    const size_t kMaxRace = 6;
    std::vector<RaceSlot> slots;
    unsigned short portNum = (unsigned short)atoi(port.c_str());
    DWORD t0 = GetTickCount();
    for (size_t i = 0; i < cands.size() && i < kMaxRace; ++i) {
        sockaddr_in addr = {};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(portNum);
        if (inet_pton(AF_INET, cands[i].c_str(), &addr.sin_addr) != 1) continue;
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET) continue;
        u_long nb = 1;
        ioctlsocket(s, FIONBIO, &nb);
        int rc = connect(s, (sockaddr*)&addr, sizeof(addr));
        bool connecting = true;
        if (rc == 0) {
            connecting = false;
        } else {
            int err = WSAGetLastError();
            if (err != WSAEWOULDBLOCK && err != WSAEINPROGRESS) {
                closesocket(s);
                continue;
            }
        }
        RaceSlot sl;
        sl.ip = cands[i];
        sl.s = s;
        sl.state = connecting ? 0 : (hello.empty() ? 3 : 1);
        sl.deadline = t0 + 2500;   // TCP 连接超时
        slots.push_back(std::move(sl));
    }
    if (slots.empty()) return INVALID_SOCKET;

    // 非阻塞发送 hello：发完进入等待 ServerHello
    auto pumpSend = [&](RaceSlot& sl, DWORD now) {
        while (sl.sent < hello.size() && sl.s != INVALID_SOCKET) {
            int n = send(sl.s, hello.data() + sl.sent, (int)(hello.size() - sl.sent), 0);
            if (n > 0) { sl.sent += (size_t)n; continue; }
            int e = WSAGetLastError();
            if (n == SOCKET_ERROR && (e == WSAEWOULDBLOCK || e == WSAEINPROGRESS)) break;
            closesocket(sl.s); sl.s = INVALID_SOCKET;
            return;
        }
        if (sl.s != INVALID_SOCKET && sl.state == 1 && sl.sent >= hello.size()) {
            sl.state = 2;
            sl.deadline = now + 4000;  // 等待 ServerHello 超时
        }
    };

    SOCKET winner = INVALID_SOCKET;
    for (;;) {
        fd_set rf, wf;
        FD_ZERO(&rf); FD_ZERO(&wf);
        int live = 0;
        for (auto& sl : slots) {
            if (sl.s == INVALID_SOCKET) continue;
            ++live;
            if (sl.state == 0 || sl.state == 1) FD_SET(sl.s, &wf);
            else if (sl.state == 2) FD_SET(sl.s, &rf);
        }
        if (live == 0) break;

        // 有 ready 候选先做坏节点复检（通常命中缓存/几百毫秒）
        for (auto& sl : slots) {
            if (sl.state != 3 || sl.s == INVALID_SOCKET) continue;
            if (!hello.empty() && IpIsPoison(host, sl.ip)) {
                MarkBadIp(host, sl.ip);
                closesocket(sl.s); sl.s = INVALID_SOCKET;
                continue;
            }
            winner = sl.s;
            sl.s = INVALID_SOCKET;   // 所有权转移给调用方
            prefixOut = sl.prefix;
            MarkGoodIp(host, sl.ip);
            EnterCriticalSection(&g_dnsCs);
            g_dnsCache[host].bestIp = sl.ip;
            g_dnsCache[host].bestAt = GetTickCount();
            LeaveCriticalSection(&g_dnsCs);
            break;
        }
        if (winner != INVALID_SOCKET) break;

        timeval tv = { 0, 50000 };   // 50ms 轮询，兼顾超时判定精度
        int r = select(0, &rf, &wf, nullptr, &tv);
        DWORD now = GetTickCount();
        if (r > 0) {
            for (auto& sl : slots) {
                if (sl.s == INVALID_SOCKET) continue;
                if (sl.state == 0 && FD_ISSET(sl.s, &wf)) {
                    int soErr = 0, len = sizeof(soErr);
                    getsockopt(sl.s, SOL_SOCKET, SO_ERROR, (char*)&soErr, &len);
                    if (soErr != 0) { closesocket(sl.s); sl.s = INVALID_SOCKET; continue; }
                    if (hello.empty()) { sl.state = 3; }
                    else { sl.state = 1; sl.deadline = now + 3000; pumpSend(sl, now); }
                } else if (sl.state == 1 && FD_ISSET(sl.s, &wf)) {
                    pumpSend(sl, now);
                } else if (sl.state == 2 && FD_ISSET(sl.s, &rf)) {
                    char buf[4096];
                    int n = recv(sl.s, buf, sizeof(buf), 0);
                    // 0x16 = Handshake（ServerHello 等）；0x15 Alert / 断开 / 超时一律淘汰
                    if (n > 0 && (unsigned char)buf[0] == 0x16) {
                        sl.prefix.assign(buf, n);
                        sl.state = 3;
                    } else if (n == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) {
                        // 尚无数据，等下次
                    } else {
                        closesocket(sl.s); sl.s = INVALID_SOCKET;
                    }
                }
            }
        }
        for (auto& sl : slots) {
            if (sl.s == INVALID_SOCKET) continue;
            if ((sl.state == 0 || sl.state == 1 || sl.state == 2) &&
                (int)(now - sl.deadline) >= 0) {
                closesocket(sl.s); sl.s = INVALID_SOCKET;
            }
        }
    }

    for (auto& sl : slots)
        if (sl.s != INVALID_SOCKET) { closesocket(sl.s); sl.s = INVALID_SOCKET; }

    if (winner == INVALID_SOCKET) {
        // 全部候选都连不上：让缓存立即过期，下次连接重新向全部 DoH 源解析，
        // 避免一直困在已失效的旧 IP 列表里（最长要等 10 分钟 TTL）
        EnterCriticalSection(&g_dnsCs);
        auto it = g_dnsCache.find(host);
        if (it != g_dnsCache.end()) {
            it->second.updatedAt = 0;
            it->second.bestIp.clear();
            it->second.badIps.clear();
        }
        LeaveCriticalSection(&g_dnsCs);
    }
    return winner;
}

// 为 SNI 反代建立上游连接（对齐 Steam++ / FastGithub 的 ConnectCallback 思路）：
// 把客户端真实的 ClientHello 直接发给候选 IP，以“能否收到 TLS ServerHello(0x16)”为判据，
// 并发竞速，最先通过验证的 IP 获胜；已读到的首段响应写入 prefixOut，由调用方转发给客户端。
static SOCKET ConnectAndVerify(const std::string& host, const std::string& port,
                               const std::string& hello, std::string& prefixOut)
{
    std::vector<std::string> cands = OrderedCandidates(host, true);
    if (cands.empty()) { prefixOut.clear(); return INVALID_SOCKET; }
    return RaceConnect(host, port, cands, hello, prefixOut);
}

// 普通 TCP 转发（1080 代理 / 非 TLS 路径）：并发竞速，最先连上的即用
static SOCKET ConnectBest(const std::string& host, const std::string& port, bool allowDoh)
{
    if (IsIpLiteral(host)) return ConnectIp(host, port, 2500);
    std::vector<std::string> cands = OrderedCandidates(host, allowDoh);
    if (cands.empty()) return INVALID_SOCKET;
    std::string noPrefix;
    return RaceConnect(host, port, cands, std::string(), noPrefix);
}

// 双向转发：支持 TCP 半关闭（一侧 FIN 只 shutdown 另一侧写方向，继续收完剩余数据），
// 避免大文件/长连接被提前截断；仅在 10 分钟完全无流量时才回收
static void Relay(SOCKET client, SOCKET remote, const std::shared_ptr<FlowStat>& flow)
{
    u_long nb = 1;
    ioctlsocket(client, FIONBIO, &nb);
    ioctlsocket(remote, FIONBIO, &nb);
    std::vector<char> buf(32768);
    bool clientOpen = true, remoteOpen = true;
    DWORD lastActive = GetTickCount();
    while (g_accelRun.load() && (clientOpen || remoteOpen)) {
        fd_set rf; FD_ZERO(&rf);
        if (clientOpen) FD_SET(client, &rf);
        if (remoteOpen) FD_SET(remote, &rf);
        timeval tv = { 1, 0 };
        int r = select(0, &rf, nullptr, nullptr, &tv);
        if (r < 0) break;
        if (r == 0) {
            if (GetTickCount() - lastActive > 600000) break;
            continue;
        }
        if (clientOpen && FD_ISSET(client, &rf)) {
            int n = recv(client, buf.data(), (int)buf.size(), 0);
            if (n == 0) {
                clientOpen = false;
                shutdown(remote, SD_SEND);
            } else if (n < 0) {
                int e = WSAGetLastError();
                if (e != WSAEWOULDBLOCK && e != WSAEINTR) { clientOpen = false; shutdown(remote, SD_SEND); }
            } else {
                lastActive = GetTickCount();
                if (!SendAll(remote, buf.data(), n, 15000)) { clientOpen = false; shutdown(remote, SD_SEND); }
                else if (flow) {
                    InterlockedExchangeAdd64(&flow->up, n);
                    InterlockedExchangeAdd64(&g_flowTotalUp, n);
                }
            }
        }
        if (remoteOpen && FD_ISSET(remote, &rf)) {
            int n = recv(remote, buf.data(), (int)buf.size(), 0);
            if (n == 0) {
                remoteOpen = false;
                shutdown(client, SD_SEND);
            } else if (n < 0) {
                int e = WSAGetLastError();
                if (e != WSAEWOULDBLOCK && e != WSAEINTR) { remoteOpen = false; shutdown(client, SD_SEND); }
            } else {
                lastActive = GetTickCount();
                if (!SendAll(client, buf.data(), n, 15000)) { remoteOpen = false; shutdown(client, SD_SEND); }
                else if (flow) {
                    InterlockedExchangeAdd64(&flow->down, n);
                    InterlockedExchangeAdd64(&g_flowTotalDown, n);
                }
            }
        }
    }
}

// ---------------------- 本地 443 SNI 反代（Steam++ 同源机制） ----------------------
static bool ParseTlsSni(const char* data, int len, std::string& host)
{
    if (len < 5 || (unsigned char)data[0] != 0x16) return false;
    int hsStart = 5;
    if (len < hsStart + 4 || (unsigned char)data[hsStart] != 0x01) return false;
    int hsLen = ((unsigned char)data[hsStart + 1] << 16) |
                ((unsigned char)data[hsStart + 2] << 8) |
                (unsigned char)data[hsStart + 3];
    int hsEnd = std::min(len, hsStart + 4 + hsLen);
    int p = hsStart + 4;
    if (p + 35 > hsEnd) return false;
    p += 2;   // version
    p += 32;  // random
    int sidLen = (unsigned char)data[p++];
    p += sidLen;
    if (p + 2 > hsEnd) return false;
    int csLen = ((unsigned char)data[p] << 8) | (unsigned char)data[p + 1];
    p += 2 + csLen;
    if (p >= hsEnd) return false;
    int compLen = (unsigned char)data[p++];
    p += compLen;
    if (p + 2 > hsEnd) return false;
    int extLen = ((unsigned char)data[p] << 8) | (unsigned char)data[p + 1];
    p += 2;
    int extEnd = std::min(hsEnd, p + extLen);
    while (p + 4 <= extEnd) {
        int type = ((unsigned char)data[p] << 8) | (unsigned char)data[p + 1];
        int elen = ((unsigned char)data[p + 2] << 8) | (unsigned char)data[p + 3];
        p += 4;
        if (p + elen > extEnd) break;
        if (type == 0x0000 && elen >= 5) {
            int q = p + 2;
            if (q + 3 <= p + elen) {
                int nameLen = ((unsigned char)data[q + 1] << 8) | (unsigned char)data[q + 2];
                if (nameLen > 0 && nameLen <= 255 && q + 3 + nameLen <= p + elen) {
                    host.assign(data + q + 3, nameLen);
                    return true;
                }
            }
        }
        p += elen;
    }
    return false;
}

static bool ParseHttpHost(const char* data, int len, std::string& host)
{
    std::string s(data, len);
    size_t p = s.find("Host:");
    if (p == std::string::npos) p = s.find("host:");
    if (p == std::string::npos) return false;
    p = s.find_first_not_of(" \t", p + 5);
    if (p == std::string::npos) return false;
    size_t e = s.find_first_of("\r\n", p);
    std::string v = s.substr(p, e == std::string::npos ? std::string::npos : e - p);
    size_t colon = v.find_last_of(':');
    if (colon != std::string::npos && v.find(']') == std::string::npos) v = v.substr(0, colon);
    if (v.empty()) return false;
    host = v;
    return true;
}

struct SniCtx { SOCKET client; bool isHttp; };

static DWORD WINAPI SniClientThread(LPVOID param)
{
    std::unique_ptr<SniCtx> ctx(static_cast<SniCtx*>(param));
    SOCKET client = ctx->client;
    SOCKET remote = INVALID_SOCKET;
    std::string initial;
    std::string host;
    DWORD recvTimeout = 5000;
    setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, (const char*)&recvTimeout, sizeof(recvTimeout));

    do {
        char buf[4096];
        DWORD t0 = GetTickCount();
        while (GetTickCount() - t0 < 4000 && initial.size() < 16384) {
            bool ok = (ctx->isHttp) ? ParseHttpHost(initial.data(), (int)initial.size(), host)
                                    : ParseTlsSni(initial.data(), (int)initial.size(), host);
            if (ok) break;
            int n = recv(client, buf, sizeof(buf), 0);
            if (n <= 0) break;
            initial.append(buf, n);
        }
        if (host.empty())
            host = (ctx->isHttp) ? ParseHttpHost(initial.data(), (int)initial.size(), host) ? host : ""
                                 : ParseTlsSni(initial.data(), (int)initial.size(), host) ? host : "";
        if (host.empty()) break;
        std::transform(host.begin(), host.end(), host.begin(),
            [](unsigned char c) { return (char)tolower(c); });
        if (!host.empty() && host.back() == '.') host.pop_back();
        std::wstring whost = Lower(AsciiToWide(host));
        std::wstring mode;
        bool matched = GetRuleMode(whost, mode);
        std::string port = ctx->isHttp ? "80" : "443";

        if (matched && mode.compare(0, 6, L"proxy=") == 0) {
            std::wstring up = mode.substr(6);
            size_t colon = up.find_last_of(L':');
            if (colon == std::wstring::npos) break;
            std::string upHost = WideToAscii(up.substr(0, colon));
            std::string upPort = WideToAscii(up.substr(colon + 1));
            remote = ConnectBest(upHost, upPort, false);
            if (remote == INVALID_SOCKET) break;
            std::string req = "CONNECT " + host + ":" + port + " HTTP/1.1\r\nHost: " +
                              host + ":" + port + "\r\n\r\n";
            if (!SendAll(remote, req.data(), (int)req.size(), 5000)) { closesocket(remote); remote = INVALID_SOCKET; break; }
            DWORD to = 8000;
            setsockopt(remote, SOL_SOCKET, SO_RCVTIMEO, (const char*)&to, sizeof(to));
            std::string resp;
            t0 = GetTickCount();
            while (resp.find("\r\n\r\n") == std::string::npos && resp.size() < 8192 &&
                   GetTickCount() - t0 < 8000) {
                int n = recv(remote, buf, sizeof(buf), 0);
                if (n <= 0) break;
                resp.append(buf, n);
            }
            if (resp.find(" 200 ") == std::string::npos) { closesocket(remote); remote = INVALID_SOCKET; break; }
        } else if (matched) {
            if (ctx->isHttp) {
                remote = ConnectBest(host, port, true);
                if (remote == INVALID_SOCKET) {
                    PostLog(L"连接失败：" + whost, true);
                    break;
                }
            } else {
                // 连接即验证：把客户端真实 ClientHello 发给候选 IP，收到 ServerHello 才接受
                std::string prefixOut;
                remote = ConnectAndVerify(host, port, initial, prefixOut);
                if (remote == INVALID_SOCKET) {
                    PostLog(L"择优连接失败：" + whost + L"（可在规则里为它配置 proxy= 上游出口）", true);
                    break;
                }
                if (!prefixOut.empty() &&
                    !SendAll(client, prefixOut.data(), (int)prefixOut.size(), 8000)) break;
                initial.clear();  // 已由 ConnectAndVerify 发出，勿重复发送
            }
        } else {
            // 未命中规则：系统 DNS 直连透传，不做任何代理解析
            ADDRINFOW hints = {};
            hints.ai_family = AF_INET; hints.ai_socktype = SOCK_STREAM;
            ADDRINFOW* res = nullptr;
            if (GetAddrInfoW(AsciiToWide(host).c_str(), AsciiToWide(port).c_str(), &hints, &res) != 0 || !res)
                break;
            for (ADDRINFOW* p = res; p && remote == INVALID_SOCKET; p = p->ai_next) {
                sockaddr_in* sin = (sockaddr_in*)p->ai_addr;
                char ip[64] = {};
                inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip));
                if (IsLoopbackIp(ip)) continue;
                remote = ConnectIp(ip, port, 1800);
            }
            FreeAddrInfoW(res);
            if (remote == INVALID_SOCKET) break;
        }
        if (!initial.empty() && !SendAll(remote, initial.data(), (int)initial.size(), 8000)) break;
        InterlockedIncrement(&g_connTotal);
        auto flow = GetFlowStat(whost);
        InterlockedIncrement(&flow->conns);
        PostLog(whost + (matched ? L" → 已加速" : L" → 直连透传"));
        Relay(client, remote, flow);
    } while (false);

    if (remote != INVALID_SOCKET) closesocket(remote);
    closesocket(client);
    InterlockedDecrement(&g_activeConns);
    return 0;
}

struct ListenCtx { std::vector<SOCKET> socks; bool isHttp; };

static DWORD WINAPI SniListenThread(LPVOID param)
{
    std::unique_ptr<ListenCtx> lc(static_cast<ListenCtx*>(param));
    bool isHttp = lc->isHttp;
    while (g_accelRun.load()) {
        fd_set rf; FD_ZERO(&rf);
        for (SOCKET ls : lc->socks)
            if (ls != INVALID_SOCKET) FD_SET(ls, &rf);
        if (rf.fd_count == 0) break;
        timeval tv = { 0, 200000 };
        int r = select(0, &rf, nullptr, nullptr, &tv);
        if (!g_accelRun.load()) break;
        if (r <= 0) continue;
        for (SOCKET listenSock : lc->socks) {
            if (!g_accelRun.load()) break;
            if (listenSock == INVALID_SOCKET || !FD_ISSET(listenSock, &rf)) continue;
            SOCKET c = accept(listenSock, nullptr, nullptr);
            if (c == INVALID_SOCKET) continue;
            if (InterlockedIncrement(&g_activeConns) > 256) {
                InterlockedDecrement(&g_activeConns);
                closesocket(c);
                continue;
            }
            SniCtx* ctx = new SniCtx{ c, isHttp };
            HANDLE h = CreateThread(nullptr, 0, SniClientThread, ctx, 0, nullptr);
            if (!h) {
                delete ctx; closesocket(c); InterlockedDecrement(&g_activeConns);
            } else CloseHandle(h);
        }
    }
    return 0;
}

// ---------------------- 备用 1080 HTTP CONNECT 代理 ----------------------
static DWORD WINAPI ProxyClientThread(LPVOID param)
{
    SOCKET client = (SOCKET)(INT_PTR)param;
    SOCKET remote = INVALID_SOCKET;
    do {
        DWORD recvTimeout = 5000;
        setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, (const char*)&recvTimeout, sizeof(recvTimeout));
        std::string req;
        char buf[4096];
        DWORD t0 = GetTickCount();
        while (req.find("\r\n\r\n") == std::string::npos && req.size() < 8192 &&
               GetTickCount() - t0 < 5000) {
            int n = recv(client, buf, sizeof(buf), 0);
            if (n <= 0) break;
            req.append(buf, n);
        }
        if (req.find("\r\n\r\n") == std::string::npos) break;
        size_t eol = req.find("\r\n");
        std::istringstream iss(req.substr(0, eol));
        std::string method, target, ver;
        iss >> method >> target >> ver;
        if (target.empty()) break;
        bool isConnect = (_stricmp(method.c_str(), "CONNECT") == 0);
        std::string host, port = isConnect ? "443" : "80", authority = target;
        if (!isConnect) {
            size_t scheme = target.find("://");
            if (scheme == std::string::npos) break;
            std::string rest = target.substr(scheme + 3);
            size_t slash = rest.find_first_of("/?");
            authority = (slash == std::string::npos) ? rest : rest.substr(0, slash);
        }
        size_t colon = authority.find_last_of(':');
        if (colon == std::string::npos) host = authority;
        else { host = authority.substr(0, colon); port = authority.substr(colon + 1); }
        if (host.empty()) break;
        std::wstring whost = Lower(AsciiToWide(host));
        std::wstring mode;
        bool matched = GetRuleMode(whost, mode);
        remote = ConnectBest(host, port, matched);
        if (remote == INVALID_SOCKET) {
            SendLiteral(client, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
            break;
        }
        if (isConnect) {
            if (!SendLiteral(client, "HTTP/1.1 200 Connection Established\r\n\r\n")) break;
        } else {
            std::string forward = req;
            size_t sp1 = req.find(' '), sp2 = req.find(' ', sp1 + 1);
            if (sp1 != std::string::npos && sp2 != std::string::npos) {
                std::string absUri = req.substr(sp1 + 1, sp2 - sp1 - 1);
                std::string path = absUri;
                size_t schemePos = absUri.find("://");
                if (schemePos != std::string::npos) {
                    size_t slash = absUri.find_first_of("/?", schemePos + 3);
                    path = (slash == std::string::npos) ? "/" : absUri.substr(slash);
                }
                forward = req.substr(0, sp1 + 1) + path + req.substr(sp2);
            }
            if (!SendAll(remote, forward.data(), (int)forward.size(), 10000)) break;
        }
        InterlockedIncrement(&g_connTotal);
        auto flow = GetFlowStat(whost);
        InterlockedIncrement(&flow->conns);
        Relay(client, remote, flow);
    } while (false);
    if (remote != INVALID_SOCKET) closesocket(remote);
    closesocket(client);
    InterlockedDecrement(&g_activeConns);
    return 0;
}

static DWORD WINAPI ProxyListenThread(LPVOID)
{
    SOCKET listenSock = g_hProxySock;
    while (g_accelRun.load() && listenSock != INVALID_SOCKET) {
        fd_set rf; FD_ZERO(&rf); FD_SET(listenSock, &rf);
        timeval tv = { 0, 200000 };
        int r = select(0, &rf, nullptr, nullptr, &tv);
        if (!g_accelRun.load()) break;
        if (r <= 0) continue;
        SOCKET c = accept(listenSock, nullptr, nullptr);
        if (c == INVALID_SOCKET) continue;
        if (InterlockedIncrement(&g_activeConns) > 256) {
            InterlockedDecrement(&g_activeConns); closesocket(c); continue;
        }
        HANDLE h = CreateThread(nullptr, 0, ProxyClientThread, (LPVOID)(INT_PTR)c, 0, nullptr);
        if (!h) { closesocket(c); InterlockedDecrement(&g_activeConns); }
        else CloseHandle(h);
    }
    return 0;
}

// ---------------------- hosts 管理与强杀自愈 ----------------------
static std::vector<std::string> SplitLines(const std::string& data)
{
    std::vector<std::string> lines;
    size_t p = 0;
    while (p < data.size()) {
        size_t e = data.find('\n', p);
        if (e == std::string::npos) { lines.push_back(data.substr(p)); break; }
        lines.push_back(data.substr(p, e - p + 1));
        p = e + 1;
    }
    return lines;
}

// 剥离 Steam++（含 Backup 块）与本程序写入的劫持块，得到用户原始 hosts 基线
static std::string StripForeignBlocks(const std::string& data)
{
    std::vector<std::string> lines = SplitLines(data);
    std::string out;
    int skip = 0;
    for (auto& ln : lines) {
        std::string t = TrimA(ln);
        if (t == "# Steam++ Start" || t == "# Steam++ Backup Start" ||
            t == "# GitHubAccel-BEGIN") { ++skip; continue; }
        if (t == "# Steam++ End" || t == "# Steam++ Backup End" ||
            t == "# GitHubAccel-END") { if (skip > 0) --skip; continue; }
        if (skip > 0) continue;
        out += ln;
    }
    return out;
}

static bool HasSteamBlock(const std::string& data)
{
    return data.find("# Steam++ Start") != std::string::npos ||
           data.find("# Steam++ Backup Start") != std::string::npos ||
           data.find("# GitHubAccel-BEGIN") != std::string::npos;
}

// 为每个启用域名分配独立的回环 IP（127.0.0.1、127.0.0.2…）。
// 原因：GitHub 的 Fastly 证书（*.github.com / *.github.io / *.githubusercontent.com）
// 同时覆盖 github.com 与 raw.githubusercontent.com 等静态域名。如果它们都指向同一个
// 127.0.0.1:443，浏览器的 HTTP/2 连接合并（connection coalescing）会把 github.com 的请求
// 复用到 raw.githubusercontent.com 的上游连接（185.199.x.x Fastly 节点）上，Fastly 随即返回
// “Fastly error: unknown domain: github.com”。每域名独立回环 IP 后，浏览器不再跨域名复用连接。
static std::vector<std::pair<std::string, std::string>> HostsEntries()
{
    std::vector<std::pair<std::string, std::string>> out;
    int idx = 1;
    for (const auto& r : g_rules) {
        if (!r.enabled || r.mode.compare(0, 6, L"proxy=") == 0) continue;
        if (r.domain.size() > 2 && r.domain[0] == L'*') continue;
        if (!IsAsciiDomain(r.domain)) continue;
        if (idx > 254) break;
        std::string dom = WideToAscii(r.domain);
        bool dup = false;
        for (const auto& kv : out) if (kv.second == dom) { dup = true; break; }
        if (dup) continue;
        out.push_back({ "127.0.0." + std::to_string(idx), dom });
        ++idx;
    }
    return out;
}

static std::string BuildHostsBlock()
{
    std::string block = "\r\n# GitHubAccel-BEGIN\r\n";
    for (const auto& kv : HostsEntries())
        block += kv.first + " " + kv.second + "\r\n";
    block += "# GitHubAccel-END\r\n";
    return block;
}

static void FlushDns()
{
    HMODULE h = LoadLibraryW(L"dnsapi.dll");
    if (h) {
        typedef DWORD (WINAPI *PFN_FLUSH)(void);
        PFN_FLUSH fn = (PFN_FLUSH)GetProcAddress(h, "DnsFlushResolverCache");
        if (fn) fn();
        FreeLibrary(h);
    }
    // 双保险：静默调用 ipconfig /flushdns，确保浏览器 DNS 缓存也刷新
    wchar_t sysdir[MAX_PATH] = {};
    GetSystemDirectoryW(sysdir, MAX_PATH);
    std::wstring cmd = std::wstring(L"\"") + sysdir + L"\\ipconfig.exe\" /flushdns";
    STARTUPINFOW si = {}; si.cb = sizeof(si);
    PROCESS_INFORMATION pi = {};
    if (CreateProcessW(nullptr, &cmd[0], nullptr, nullptr, FALSE,
        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 3000);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
    InternetSetOptionW(nullptr, INTERNET_OPTION_SETTINGS_CHANGED, nullptr, 0);
}

// 根据原始基线重建 hosts（供接管/还原共用）
static bool WriteHostsFromBaseline(const std::string& baseline, bool withBlock)
{
    std::string content = baseline;
    if (withBlock) content += BuildHostsBlock();
    if (!WriteFileBytes(GetHostsPath(), content)) {
        PostLog(L"写入 hosts 失败：请以管理员身份运行（点启动加速时会自动请求提权）", true);
        return false;
    }
    FlushDns();
    return true;
}

static bool ApplyHosts()
{
    std::string original;
    std::wstring bak = GetHostsBakPath();
    if (ReadFileBytes(bak, original)) {
        // 已有备份，以备份为基线（避免叠加）
    } else {
        std::string current;
        if (!ReadFileBytes(GetHostsPath(), current)) {
            PostLog(L"无法读取 hosts 文件", true);
            return false;
        }
        original = StripForeignBlocks(current);
        if (!WriteFileBytes(bak, original)) {
            PostLog(L"无法保存 hosts 原始备份，已取消接管", true);
            return false;
        }
    }
    if (!WriteHostsFromBaseline(original, true)) return false;
    FILE* fp = nullptr;
    if (_wfopen_s(&fp, GetHostsFlagPath().c_str(), L"w") == 0 && fp) fclose(fp);
    PostLog(L"已接管 hosts（" + std::to_wstring(g_rules.size()) + L" 条规则）并刷新 DNS");
    return true;
}

static void RestoreHosts(const std::wstring& reason, bool deleteBackup = true)
{
    std::string original;
    if (!ReadFileBytes(GetHostsBakPath(), original)) {
        // 无备份也要清掉自己的块与 Steam++ 残留，避免 127.0.0.1 黑洞
        std::string current;
        if (ReadFileBytes(GetHostsPath(), current)) {
            std::string cleaned = StripForeignBlocks(current);
            if (cleaned != current && !WriteFileBytes(GetHostsPath(), cleaned)) {
                // 非管理员身份写入失败：保留标记文件，等提权后或手动“还原 hosts”再重试
                g_hostsWarn = true;
                PostLog(L"hosts 暂未还原（需要管理员权限），请点“还原 hosts”修复", true);
                return;
            }
        }
        FlushDns();
        DeleteFileW(GetHostsFlagPath().c_str());
        return;
    }
    if (!WriteHostsFromBaseline(original, false)) {
        // 写入失败（如上次被强制结束后以普通权限启动）：保留备份与标记文件，等待下次管理员启动或手动还原
        g_hostsWarn = true;
        PostLog(L"hosts 暂未还原（需要管理员权限），请点“还原 hosts”修复", true);
        return;
    }
    DeleteFileW(GetHostsFlagPath().c_str());
    if (deleteBackup) DeleteFileW(GetHostsBakPath().c_str());
    if (!reason.empty()) PostLog(reason);
}

static bool IsForeignPortListener(unsigned short port);
static bool IsAdmin();

// 仅剥离本程序的 # GitHubAccel-BEGIN/END 块；兼容 BEGIN 与上一行粘连的情况
static std::string StripSelfBlock(const std::string& data)
{
    const char* B = "# GitHubAccel-BEGIN";
    const char* E = "# GitHubAccel-END";
    std::string out = data;
    for (;;) {
        size_t s = out.find(B);
        if (s == std::string::npos) break;
        size_t lineStart = out.rfind('\n', s);
        lineStart = (lineStart == std::string::npos) ? 0 : lineStart + 1;
        size_t first = out.find_first_not_of(" \t\r", lineStart);
        size_t cut = (first != std::string::npos && first < s) ? lineStart : s;
        size_t e = out.find(E, s);
        if (e == std::string::npos) out.erase(cut);
        else {
            size_t eol = out.find('\n', e);
            out.erase(cut, (eol == std::string::npos ? out.size() : eol + 1) - cut);
        }
    }
    return out;
}

static void CleanStaleHosts()
{
    // 即使标记文件丢失，只要 443 无人监听却存在本程序劫持块，管理员权限下自动修复
    std::string data;
    if (ReadFileBytes(GetHostsPath(), data) &&
        data.find("# GitHubAccel-BEGIN") != std::string::npos &&
        !g_accelRun.load() && !IsForeignPortListener(SNI_PORT) && IsAdmin()) {
        std::string clean = StripSelfBlock(data);
        if (clean != data) {
            WriteFileBytes(GetHostsPath(), clean);
            FlushDns();
            PostLog(L"已自动清理无监听的 hosts 残留，网络恢复正常");
        }
    }
    if (GetFileAttributesW(GetHostsFlagPath().c_str()) != INVALID_FILE_ATTRIBUTES) {
        RestoreHosts(L"检测到上次程序被强制结束，已自动还原 hosts，网络恢复正常");
    }
}

// 启动时检测 hosts 残留：有本程序劫持块但对应回环 IP 的 443 无人监听
static void CheckHostsResidue()
{
    std::string data;
    if (!ReadFileBytes(GetHostsPath(), data)) return;
    // 找到 github.com 在 hosts 里被映射到的回环 IP（新版本每域名独立 127.0.0.x）
    std::string mappedIp;
    if (HasSteamBlock(data)) {
        for (auto& ln : SplitLines(data)) {
            std::string t = TrimA(ln);
            size_t sp = t.find(' ');
            if (sp == std::string::npos) continue;
            std::string ip = t.substr(0, sp);
            std::string dom = TrimA(t.substr(sp + 1));
            if (dom == "github.com" && ip.compare(0, 4, "127.") == 0) { mappedIp = ip; break; }
        }
    }
    if (mappedIp.empty()) { g_hostsWarn = false; return; }
    SOCKET probe = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    bool listening = false;
    if (probe != INVALID_SOCKET) {
        sockaddr_in addr = {};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(SNI_PORT);
        inet_pton(AF_INET, mappedIp.c_str(), &addr.sin_addr);
        listening = (connect(probe, (sockaddr*)&addr, sizeof(addr)) == 0);
        closesocket(probe);
    }
    g_hostsWarn = !listening;
    if (g_hostsWarn)
        PostLog(L"警告：hosts 有劫持残留但本地 443 无监听，浏览器会打不开 GitHub；点“还原 hosts”修复", true);
}

static bool IsAdmin()
{
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    TOKEN_ELEVATION elev = {};
    DWORD sz = sizeof(elev);
    bool ok = GetTokenInformation(tok, TokenElevation, &elev, sizeof(elev), &sz) != FALSE &&
              elev.TokenIsElevated != 0;
    CloseHandle(tok);
    return ok;
}

static bool ElevateAndRestart(HWND hwnd)
{
    wchar_t exe[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, exe, MAX_PATH);
    HINSTANCE r = ShellExecuteW(hwnd, L"runas", exe, L"--start", nullptr, SW_SHOWNORMAL);
    if ((INT_PTR)r > 32) {
        PostLog(L"已请求管理员权限，正在以管理员身份重新启动…");
        return true;
    }
    PostLog(L"未获得管理员权限；写 hosts 需要管理员，或可在“网络检测”页查看诊断", true);
    return false;
}

// ---------------------- 启动 / 停止 ----------------------
static void SetTab(int t);
// 检测是否有其他进程监听指定端口（避免与 Steam++ 的 0.0.0.0:443 冲突导致分流不确定）
static bool IsForeignPortListener(unsigned short port)
{
    DWORD size = 0;
    if (GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET,
        TCP_TABLE_OWNER_PID_LISTENER, 0) != ERROR_INSUFFICIENT_BUFFER)
        return false;
    std::vector<BYTE> buf(size);
    PMIB_TCPTABLE_OWNER_PID tbl = (PMIB_TCPTABLE_OWNER_PID)buf.data();
    if (GetExtendedTcpTable(tbl, &size, FALSE, AF_INET,
        TCP_TABLE_OWNER_PID_LISTENER, 0) != NO_ERROR)
        return false;
    DWORD self = GetCurrentProcessId();
    for (DWORD i = 0; i < tbl->dwNumEntries; ++i)
        if (tbl->table[i].dwLocalPort == (DWORD)htons(port) &&
            tbl->table[i].dwOwningPid != self)
            return true;
    return false;
}

static bool BindListen(SOCKET& sock, unsigned short port, const char* ip = "127.0.0.1")
{
    sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET) return false;
    int yes = 1;
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, (const char*)&yes, sizeof(yes));
    sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    inet_pton(AF_INET, ip, &addr.sin_addr);
    if (bind(sock, (sockaddr*)&addr, sizeof(addr)) == SOCKET_ERROR ||
        listen(sock, 128) == SOCKET_ERROR) {
        closesocket(sock);
        sock = INVALID_SOCKET;
        return false;
    }
    return true;
}

// 说明：这里原本有一个“每 5 分钟清空 DNS 缓存并重新探测/重排最优 IP”的后台线程。
// 对照 Steam++（BeyondDimension/SteamTools）的 ReverseProxyHttpClientHandler 可以确认：
// 它没有任何周期性重排 IP 的定时器——DNS 只在新连接需要时按服务器列表解析，
// 选定可连通的地址后由连接池一直复用；只有当前地址真的连不上才在本次连接里换下一个。
// 周期性清缓存重选会造成“每隔几分钟最优 IP 被换掉、新连接重新解析/握手”，体感就是时断时续，
// 因此改为：最优 IP 粘滞沿用，仅在其连接失败时切换（见 OrderedCandidates / ConnectAndVerify）。

static void CancelDiag(const wchar_t* why);

static void StartAccel(HWND hwnd)
{
    if (g_accelRun.load()) return;
    if (!IsAdmin()) {
        if (ElevateAndRestart(hwnd)) {
            PostQuitMessage(0);
        }
        return;
    }
    CancelDiag(L"加速已启动，检测已停止；需要时请手动点“全部检测”");
    if (IsForeignPortListener(SNI_PORT)) {
        PostLog(L"443 已被其他加速器（Steam++ / Clash 等）占用，请先完全退出它再启动", true);
        return;
    }
    // 需要监听的回环地址：127.0.0.1（兜底） + hosts 中每个加速域名各自分配的 127.0.0.x
    std::vector<std::string> bindIps;
    bindIps.push_back("127.0.0.1");
    for (const auto& kv : HostsEntries())
        if (std::find(bindIps.begin(), bindIps.end(), kv.first) == bindIps.end())
            bindIps.push_back(kv.first);

    g_sniSocks.clear(); g_httpSocks.clear(); g_listenThreads.clear();
    bool bindOk = true;
    for (const auto& ip : bindIps) {
        SOCKET s = INVALID_SOCKET;
        if (BindListen(s, SNI_PORT, ip.c_str())) g_sniSocks.push_back(s);
        else {
            bindOk = false;
            PostLog(L"无法监听 " + AsciiToWide(ip) + L":443：请退出 Steam++ / Clash 等占用 443 的加速器后再启动", true);
            break;
        }
    }
    if (!bindOk) {
        for (SOCKET s : g_sniSocks) closesocket(s);
        g_sniSocks.clear();
        return;
    }
    if (!ApplyHosts()) {
        for (SOCKET s : g_sniSocks) closesocket(s);
        g_sniSocks.clear();
        return;
    }
    for (const auto& ip : bindIps) {
        SOCKET s = INVALID_SOCKET;
        if (BindListen(s, 80, ip.c_str())) g_httpSocks.push_back(s);   // 明文 HTTP 80（可选，失败不影响 HTTPS）
    }
    BindListen(g_hProxySock, PROXY_PORT, "127.0.0.1");  // 备用 1080（不接管系统代理）
    g_accelRun.store(true);
    g_hostsWarn = false;
    auto spawnListeners = [](const std::vector<SOCKET>& socks, bool isHttp) {
        // Windows fd_set 上限 64，按 60 个一组拆分监听线程
        for (size_t i = 0; i < socks.size(); i += 60) {
            std::vector<SOCKET> chunk(socks.begin() + i, socks.begin() + std::min(socks.size(), i + 60));
            HANDLE h = CreateThread(nullptr, 0, SniListenThread,
                new ListenCtx{ std::move(chunk), isHttp }, 0, nullptr);
            if (h) g_listenThreads.push_back(h);
        }
    };
    spawnListeners(g_sniSocks, false);
    spawnListeners(g_httpSocks, true);
    if (g_hProxySock != INVALID_SOCKET)
        g_hProxyThread = CreateThread(nullptr, 0, ProxyListenThread, nullptr, 0, nullptr);
    PostLog(L"加速已启动 · 证书校验择优");
    UpdateStatus();
    SetTab(2);   // 加速成功后自动切到流量监控页
}

static void StopAccel()
{
    if (!g_accelRun.load()) return;
    CancelDiag(L"加速已停止，检测已停止；需要时请手动点“全部检测”");
    g_accelRun.store(false);
    for (SOCKET s : g_sniSocks) if (s != INVALID_SOCKET) closesocket(s);
    for (SOCKET s : g_httpSocks) if (s != INVALID_SOCKET) closesocket(s);
    g_sniSocks.clear(); g_httpSocks.clear();
    if (g_hProxySock != INVALID_SOCKET) { closesocket(g_hProxySock); g_hProxySock = INVALID_SOCKET; }
    for (HANDLE h : g_listenThreads) { if (h) { WaitForSingleObject(h, 800); CloseHandle(h); } }
    g_listenThreads.clear();
    if (g_hProxyThread) { WaitForSingleObject(g_hProxyThread, 800); CloseHandle(g_hProxyThread); g_hProxyThread = nullptr; }
    RestoreHosts(L"已停止加速并还原 hosts 与 DNS");
    PostLog(L"加速已停止");
    UpdateStatus();
}

// ---------------------- 网络检测（异步，结果投递回 UI） ----------------------
// 语义对齐 Steam++ NetworkTestService：
//   TestDNSAsync/TestDNSOverHttpsAsync —— DNS 查询返回 A 记录即视为解析成功；
//   TestOpenUrlAsync                  —— GET 目标 URL，拿到 HTTP 响应（不限状态码）即视为连通。
static int HttpStatus(const std::wstring& host, const std::wstring& path, DWORD& msOut, DWORD& errOut, bool& poisonOut)
{
    poisonOut = false;
    DWORD t0 = GetTickCount();
    HINTERNET hSession = WinHttpOpen(L"GitHubAccel-Diag/1.0",
        WINHTTP_ACCESS_TYPE_NO_PROXY, nullptr, nullptr, 0);
    if (!hSession) { errOut = GetLastError(); msOut = GetTickCount() - t0; return 0; }
    WinHttpSetTimeouts(hSession, 4000, 4000, 5000, 5000);
    HINTERNET hConnect = WinHttpConnect(hSession, host.c_str(), INTERNET_DEFAULT_HTTPS_PORT, 0);
    HINTERNET hReq = hConnect
        ? WinHttpOpenRequest(hConnect, L"GET", path.c_str(), nullptr, nullptr, nullptr, WINHTTP_FLAG_SECURE)
        : nullptr;
    int status = 0;
    if (!hReq || !WinHttpSendRequest(hReq, nullptr, 0, nullptr, 0, 0, 0) ||
        !WinHttpReceiveResponse(hReq, nullptr)) {
        errOut = GetLastError();
    } else {
        DWORD sz = sizeof(status);
        WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            nullptr, &status, &sz, nullptr);
        errOut = 0;
        // 400 且正文是 GitHub 的 "invalid request" 页面：说明连到了坏节点（与 IpIsPoison 同一判据）
        if (status == 400) {
            std::string body;
            char buf[2048];
            DWORD n = 0;
            while (body.size() < 8192 && WinHttpReadData(hReq, buf, sizeof(buf), &n) && n > 0)
                body.append(buf, n);
            for (auto& ch : body) ch = (char)tolower((unsigned char)ch);
            if (body.find("you have sent an invalid request") != std::string::npos) poisonOut = true;
        }
    }
    if (hReq) WinHttpCloseHandle(hReq);
    if (hConnect) WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    msOut = GetTickCount() - t0;
    return status;
}

static bool DiagCanceled(int gen) { return g_diagGen.load() != gen; }

// 停止当前检测：作废轮次（在途结果一律丢弃）、复位“检测中”行、可选写一条日志。
// 加速启动/停止、重新点“全部检测”时都会调用，检测只保留手动触发。
static void CancelDiag(const wchar_t* why)
{
    bool wasRunning = g_diagRunning.exchange(false);
    g_diagGen.fetch_add(1);
    g_diagQueue.store(0x3fffffff);
    EnterCriticalSection(&g_diagCs);
    for (auto& it : g_diag) {
        if (it.latency == -2) { it.latency = 0; it.ip = L"—"; it.status = L"已停止"; }
    }
    LeaveCriticalSection(&g_diagCs);
    if (g_hDiagList) InvalidateRect(g_hDiagList, nullptr, FALSE);
    if (g_hMainHwnd) InvalidateRect(g_hMainHwnd, &g_L.summary, FALSE);
    if (wasRunning && why && *why) SetLog(why);
}

// 单个目标的连通性检测，分两步（对齐 Steam++ NetworkTestService 的检测原语）：
//   1) DNS 查询（TestDNSAsync）：DoH 返回 A 记录即解析成功
//   2) HTTP 打开（TestOpenUrlAsync）：GET https://域名/ ，拿到响应头即算连通（不限状态码）
// 不再以额外的 TLS 择优探测决定成败；IP 列显示加速链路实际采用的 IP（没有则显示解析出的第一个）
static void RunDiagOne(int idx, int gen)
{
    if (DiagCanceled(gen)) return;
    std::wstring domain;
    EnterCriticalSection(&g_diagCs);
    if (idx >= 0 && idx < (int)g_diag.size()) domain = g_diag[idx].domain;
    LeaveCriticalSection(&g_diagCs);
    if (domain.empty() || DiagCanceled(gen)) return;
    std::string h = WideToAscii(domain);

    DiagResult res;
    res.gen = gen;
    res.domain = domain;

    // 1) DNS 解析
    std::vector<std::string> ips = ResolveCandidates(h);
    if (DiagCanceled(gen)) return;
    if (ips.empty()) {
        res.latency = -1;
        res.ip = L"—";
        res.status = L"DNS 解析失败";
        if (g_hMainHwnd) PostMessageW(g_hMainHwnd, WM_APP_DIAG, (WPARAM)idx, (LPARAM)new DiagResult{ res });
        return;
    }
    std::string showIp;
    EnterCriticalSection(&g_dnsCs);
    auto cit = g_dnsCache.find(h);
    if (cit != g_dnsCache.end() && !cit->second.bestIp.empty()) showIp = cit->second.bestIp;
    LeaveCriticalSection(&g_dnsCs);
    res.ip = AsciiToWide(showIp.empty() ? ips[0] : showIp);

    // 2) HTTP 连通性（加速运行时走 hosts -> 本地反代，端到端验证加速链路；未运行时为直连）
    DWORD ms = 0, err = 0;
    bool poison = false;
    int status = HttpStatus(domain, L"/", ms, err, poison);
    if (DiagCanceled(gen)) return;   // 等待期间若已切换加速/取消，结果作废
    if (status > 0 && !poison) {
        res.latency = (int)ms;
        res.status = L"HTTP " + std::to_wstring(status);
    } else if (poison) {
        res.latency = -1;
        res.status = L"异常节点 (400)";
    } else {
        res.latency = -1;
        if (g_hostsWarn) res.status = L"443 无监听 / hosts 残留";
        else if (err == 12002) res.status = L"连接超时";
        else if (err == 12007 || err == 12029) res.status = L"无法连接";
        else if (err == 12030) res.status = L"连接中断";
        else res.status = L"请求失败 (" + std::to_wstring(err) + L")";
    }
    if (g_hMainHwnd && !DiagCanceled(gen))
        PostMessageW(g_hMainHwnd, WM_APP_DIAG, (WPARAM)idx, (LPARAM)new DiagResult{ res });
}

static DWORD WINAPI DiagWorkerThread(LPVOID p)
{
    int gen = (int)(INT_PTR)p;
    for (;;) {
        if (DiagCanceled(gen)) break;
        int idx = g_diagQueue.fetch_add(1);   // 从第一行开始按顺序检测，顶部结果先出
        if (idx >= (int)g_diag.size()) break;
        RunDiagOne(idx, gen);
    }
    return 0;
}

struct DiagSingleCtx { int idx; int gen; };

static DWORD WINAPI DiagSingleThread(LPVOID p)
{
    std::unique_ptr<DiagSingleCtx> c(static_cast<DiagSingleCtx*>(p));
    RunDiagOne(c->idx, c->gen);
    return 0;
}

static void StartDiagAll()
{
    if (g_diag.empty()) RebuildDiagItems();
    CancelDiag(nullptr);          // 上一轮未跑完先作废，再开新一轮
    g_diagRunning.store(true);
    int gen = g_diagGen.load();
    EnterCriticalSection(&g_diagCs);
    for (auto& it : g_diag) { it.latency = -2; it.ip = L"—"; it.status = L"检测中"; }
    int count = (int)g_diag.size();
    LeaveCriticalSection(&g_diagCs);
    InvalidateRect(g_hDiagList, nullptr, FALSE);
    if (g_hMainHwnd) InvalidateRect(g_hMainHwnd, &g_L.summary, FALSE);
    g_diagQueue.store(0);
    // 检测项之间互不依赖（各自解析 DoH、探测 IP、发一次 HTTP），全部是网络等待，
    // 因此同时开多个工作线程并行跑：顶部行仍按顺序先分配，谁先测完谁先回填。
    int workers = std::min(16, count);
    for (int i = 0; i < workers; ++i) {
        HANDLE h = CreateThread(nullptr, 0, DiagWorkerThread, (LPVOID)(INT_PTR)gen, 0, nullptr);
        if (h) CloseHandle(h);
    }
    SetLog(L"正在检测 " + std::to_wstring(count) + L" 个目标…");
}

static void StartDiagOne(int idx)
{
    if (g_diagRunning.load()) return;   // 全部检测进行中时不重复单测
    if (idx < 0 || idx >= (int)g_diag.size() || g_diag[idx].latency == -2) return;
    g_diag[idx].latency = -2;
    g_diag[idx].ip = L"检测中…";
    g_diag[idx].status = L"检测中";
    InvalidateRect(g_hDiagList, nullptr, FALSE);
    auto* ctx = new DiagSingleCtx{ idx, g_diagGen.load() };
    HANDLE h = CreateThread(nullptr, 0, DiagSingleThread, ctx, 0, nullptr);
    if (h) CloseHandle(h); else delete ctx;
}

// ---------------------- 自绘通用组件 ----------------------
static int DrawTextR(HDC hdc, const wchar_t* text, int len, const RECT& rc, UINT uFormat)
{
    RECT r = rc;
    return ::DrawTextW(hdc, text, len, &r, uFormat);
}

static int DrawTextR(HDC hdc, const wchar_t* text, int len, LPRECT rc, UINT uFormat)
{
    return ::DrawTextW(hdc, text, len, rc, uFormat);
}

static void DrawCard(HDC hdc, RECT rc)
{
    HBRUSH br = CreateSolidBrush(CLR_CARD);
    HPEN pen = CreatePen(PS_SOLID, 1, CLR_BORDER);
    HBRUSH ob = (HBRUSH)SelectObject(hdc, br);
    HPEN op = (HPEN)SelectObject(hdc, pen);
    RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, 14, 14);
    SelectObject(hdc, ob); SelectObject(hdc, op);
    DeleteObject(br); DeleteObject(pen);
}

static void DrawDot(HDC hdc, int x, int y, COLORREF color)
{
    HBRUSH br = CreateSolidBrush(color);
    HPEN pen = CreatePen(PS_SOLID, 1, color);
    HBRUSH ob = (HBRUSH)SelectObject(hdc, br);
    HPEN op = (HPEN)SelectObject(hdc, pen);
    Ellipse(hdc, x - 5, y - 5, x + 5, y + 5);
    SelectObject(hdc, ob); SelectObject(hdc, op);
    DeleteObject(br); DeleteObject(pen);
}

static void DrawPill(HDC hdc, RECT rc, const wchar_t* text, COLORREF accent)
{
    HBRUSH br = CreateSolidBrush(CLR_CARD);
    HPEN pen = CreatePen(PS_SOLID, 1, accent);
    HBRUSH ob = (HBRUSH)SelectObject(hdc, br);
    HPEN op = (HPEN)SelectObject(hdc, pen);
    RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, 10, 10);
    SelectObject(hdc, ob); SelectObject(hdc, op);
    DeleteObject(br); DeleteObject(pen);
    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, accent);
    HFONT of = (HFONT)SelectObject(hdc, g_hFontSmall);
    DrawTextR(hdc, text, -1, &rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    SelectObject(hdc, of);
}

// 按百分比在两色之间混合（pct 为 b 的占比）
static COLORREF MixColor(COLORREF a, COLORREF b, int pct)
{
    auto ch = [&](int x, int y) { return (BYTE)((x * (100 - pct) + y * pct) / 100); };
    return RGB(ch(GetRValue(a), GetRValue(b)), ch(GetGValue(a), GetGValue(b)),
               ch(GetBValue(a), GetBValue(b)));
}

// 自绘按钮窗口过程：跟踪鼠标悬停，驱动按钮出现与防双开弹窗一致的悬停/按下反馈
static LRESULT CALLBACK OwnerBtnProc(HWND h, UINT msg, WPARAM wParam, LPARAM lParam)
{
    switch (msg) {
    case WM_MOUSEMOVE:
        if (g_hotBtn != h) {
            HWND old = g_hotBtn;
            g_hotBtn = h;
            if (old) InvalidateRect(old, nullptr, FALSE);
            InvalidateRect(h, nullptr, FALSE);
            TRACKMOUSEEVENT tme = { sizeof(tme), TME_LEAVE, h, 0 };
            TrackMouseEvent(&tme);
        }
        break;
    case WM_MOUSELEAVE:
        if (g_hotBtn == h) {
            g_hotBtn = nullptr;
            InvalidateRect(h, nullptr, FALSE);
        }
        break;
    case WM_CAPTURECHANGED:
    case WM_ENABLE:
        if (g_hotBtn == h) {
            g_hotBtn = nullptr;
            InvalidateRect(h, nullptr, FALSE);
        }
        break;
    case WM_NCDESTROY:
        if (g_hotBtn == h) g_hotBtn = nullptr;
        break;
    }
    return CallWindowProcW(g_btnOldProc, h, msg, wParam, lParam);
}

static void DrawOwnerButton(DRAWITEMSTRUCT* p, int kind)
{
    HDC hdc = p->hDC;
    FillRect(hdc, &p->rcItem, p->CtlID == IDC_BTN_THEME ? g_hCardBrush : g_hBgBrush);
    const bool pressed = (p->itemState & ODS_SELECTED) != 0;
    const bool hot = (g_hotBtn == p->hwndItem) && !(p->itemState & ODS_DISABLED);
    const bool darkBg = (GetRValue(CLR_BG) + GetGValue(CLR_BG) + GetBValue(CLR_BG)) < 300;

    // 与防双开弹窗一致的配色逻辑：
    // 主色按钮：常态 = 主色，悬停略微提亮，按下加深；
    // 次要按钮：常态 = 浅底白/深色卡片 + 细描边，悬停带一点主色，按下再深一档。
    COLORREF bg = CLR_BTN2_BG, border = CLR_BTN2_BORDER, fg = CLR_TEXT;
    auto accentColors = [&](COLORREF base, COLORREF press, COLORREF text) {
        border = base;
        bg = pressed ? press : (hot ? MixColor(base, RGB(255, 255, 255), darkBg ? 14 : 8) : base);
        fg = text;
    };
    if (kind == 1 || kind == 4) {
        accentColors(CLR_ACCENT, CLR_ACCENT_DOWN, CLR_BTN_TEXT);
    } else if (kind == 2) {
        accentColors(CLR_OK, MixColor(CLR_OK, RGB(0, 0, 0), 18), RGB(16, 32, 24));
    } else if (kind == 3) {
        accentColors(CLR_DANGER, MixColor(CLR_DANGER, RGB(0, 0, 0), 18), CLR_BTN_TEXT);
    } else {
        // 次要按钮：白底细描边（深色主题为卡片色），悬停带一点主色，按下取主题的按压色
        if (pressed) bg = CLR_BTN2_DOWN;
        else if (hot) bg = darkBg ? MixColor(CLR_BTN2_BG, RGB(255, 255, 255), 9)
                                  : MixColor(CLR_BTN2_BG, CLR_ACCENT, 6);
        fg = CLR_TEXT;
    }

    HBRUSH hBrush = CreateSolidBrush(bg);
    HPEN hPen = CreatePen(PS_SOLID, 1, border);
    HBRUSH hOldB = (HBRUSH)SelectObject(hdc, hBrush);
    HPEN hOldP = (HPEN)SelectObject(hdc, hPen);
    RoundRect(hdc, p->rcItem.left, p->rcItem.top, p->rcItem.right, p->rcItem.bottom, 12, 12);
    SelectObject(hdc, hOldB); SelectObject(hdc, hOldP);
    DeleteObject(hBrush); DeleteObject(hPen);

    // 键盘焦点提示：与弹窗一致的外圈主色描边（鼠标操作时不显示）
    if ((p->itemState & ODS_FOCUS) && !pressed && !hot &&
        !(SendMessageW(p->hwndItem, WM_QUERYUISTATE, 0, 0) & UISF_HIDEFOCUS)) {
        HPEN fp = CreatePen(PS_SOLID, 1, CLR_ACCENT);
        HPEN ofp = (HPEN)SelectObject(hdc, fp);
        HBRUSH obr = (HBRUSH)SelectObject(hdc, GetStockObject(NULL_BRUSH));
        RoundRect(hdc, p->rcItem.left - 3, p->rcItem.top - 3, p->rcItem.right + 3, p->rcItem.bottom + 3, 15, 15);
        SelectObject(hdc, obr); SelectObject(hdc, ofp);
        DeleteObject(fp);
    }

    wchar_t text[64] = {};
    GetWindowTextW(p->hwndItem, text, 64);
    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, fg);
    HFONT hOldF = (HFONT)SelectObject(hdc, g_hFont);
    RECT rc = p->rcItem;
    DrawTextR(hdc, text, -1, &rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    SelectObject(hdc, hOldF);
}

static void DrawScrollBar(HDC hdc, RECT rc, int total, int scroll, int maxScr, int rowH, int headH)
{
    HBRUSH tb = CreateSolidBrush(CLR_HEAD);
    FillRect(hdc, &rc, tb);
    DeleteObject(tb);
    int trackH = rc.bottom - headH;
    int visibleRows = std::max(1, trackH / rowH);
    int thumbH = std::max(28, trackH * visibleRows / std::max(1, total));
    if (thumbH > trackH - 8) thumbH = trackH - 8;
    int thumbTop = headH + (int)((double)scroll / std::max(1, maxScr) * (trackH - thumbH));
    RECT thumb = { rc.left + 2, thumbTop, rc.right - 2, thumbTop + thumbH };
    HBRUSH sb = CreateSolidBrush(CLR_BORDER);
    FillRect(hdc, &thumb, sb);
    DeleteObject(sb);
}

static void DrawFlowChart(HDC hdc, const RECT& card)
{
    DrawCard(hdc, card);
    SetBkMode(hdc, TRANSPARENT);
    HFONT of = (HFONT)SelectObject(hdc, g_hFontSmall);
    SetTextColor(hdc, CLR_MUTED);
    DrawTextR(hdc, L"实时流量 · 近 60 秒", -1,
        RECT{ card.left + 14, card.top + 6, card.left + 180, card.top + 28 },
        DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    std::wstring rate = L"↓ " + FormatBytes(g_flowDownSpeed) + L"/s    ↑ " +
                        FormatBytes(g_flowUpSpeed) + L"/s";
    SetTextColor(hdc, CLR_OK);
    DrawTextR(hdc, rate.c_str(), -1,
        RECT{ card.left + 180, card.top + 6, card.right - 14, card.top + 28 },
        DT_RIGHT | DT_VCENTER | DT_SINGLELINE);

    RECT plot = { card.left + 14, card.top + 32, card.right - 14, card.bottom - 12 };
    int pw = plot.right - plot.left, ph = plot.bottom - plot.top;
    if (pw > 4 && ph > 4) {
        HPEN grid = CreatePen(PS_SOLID, 1, CLR_ROW_LINE);
        HPEN og = (HPEN)SelectObject(hdc, grid);
        for (int i = 0; i <= 4; ++i) {
            int y = plot.top + ph * i / 4;
            MoveToEx(hdc, plot.left, y, nullptr); LineTo(hdc, plot.right, y);
        }
        SelectObject(hdc, og); DeleteObject(grid);
        int peak = 1024;
        for (int i = 0; i < 60; ++i)
            peak = std::max(peak, std::max(g_flowChartDown[i], g_flowChartUp[i]));
        auto drawLine = [&](int* data, COLORREF col) {
            HPEN pen = CreatePen(PS_SOLID, 2, col);
            HPEN op = (HPEN)SelectObject(hdc, pen);
            for (int i = 0; i < 59; ++i) {
                int a = (g_flowChartPos + i) % 60;
                int b = (g_flowChartPos + i + 1) % 60;
                int x1 = plot.left + pw * i / 59, x2 = plot.left + pw * (i + 1) / 59;
                int y1 = plot.bottom - (int)std::min<LONG64>(ph, (LONG64)data[a] * ph / peak);
                int y2 = plot.bottom - (int)std::min<LONG64>(ph, (LONG64)data[b] * ph / peak);
                MoveToEx(hdc, x1, y1, nullptr); LineTo(hdc, x2, y2);
            }
            SelectObject(hdc, op); DeleteObject(pen);
        };
        drawLine(g_flowChartUp, CLR_ACCENT);
        drawLine(g_flowChartDown, CLR_OK);
    }
    SelectObject(hdc, of);
}

// ---------------------- 自绘规则列表 ----------------------
static int MaxRuleScroll()
{
    RECT rc = {};
    if (g_hRuleList) GetClientRect(g_hRuleList, &rc);
    int visible = (rc.bottom - rc.top - HEAD_H) / ROW_H;
    return std::max(0, (int)g_rules.size() - visible);
}

static LRESULT CALLBACK RuleListProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    int maxScr = MaxRuleScroll();
    if (g_listScroll > maxScr) g_listScroll = maxScr;
    if (msg == WM_ERASEBKGND) return 1;

    if (msg == WM_PAINT) {
        PAINTSTRUCT ps;
        HDC hdcReal = BeginPaint(hwnd, &ps);
        RECT rc; GetClientRect(hwnd, &rc);
        HDC hdc = CreateCompatibleDC(hdcReal);
        HBITMAP hBmp = CreateCompatibleBitmap(hdcReal,
            (int)std::max<LONG>(1, rc.right), (int)std::max<LONG>(1, rc.bottom));
        HBITMAP hOldBmp = (HBITMAP)SelectObject(hdc, hBmp);
        FillRect(hdc, &rc, g_hCardBrush);
        int bodyW = rc.right - SCROLL_W;
        int col1 = std::max(92, bodyW * 92 / 718);
        int col2 = std::max(col1 + 140, bodyW * 400 / 718);

        RECT hr = { 0, 0, rc.right, HEAD_H };
        HBRUSH hb = CreateSolidBrush(CLR_HEAD);
        FillRect(hdc, &hr, hb); DeleteObject(hb);
        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, CLR_MUTED);
        HFONT of = (HFONT)SelectObject(hdc, g_hFontSmall);
        RECT t1 = { 14, 0, col1, HEAD_H };
        RECT t2 = { col1 + 12, 0, col2, HEAD_H };
        RECT t3 = { col2 + 12, 0, bodyW, HEAD_H };
        DrawTextR(hdc, L"状态", -1, &t1, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        DrawTextR(hdc, L"加速域名", -1, &t2, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        DrawTextR(hdc, L"转发模式", -1, &t3, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        SelectObject(hdc, of);

        HPEN sep = CreatePen(PS_SOLID, 1, CLR_BORDER);
        HPEN ops = (HPEN)SelectObject(hdc, sep);
        MoveToEx(hdc, 0, HEAD_H - 1, nullptr);
        LineTo(hdc, rc.right, HEAD_H - 1);
        SelectObject(hdc, ops); DeleteObject(sep);

        int visible = (rc.bottom - rc.top - HEAD_H) / ROW_H;
        for (int i = 0; i < visible && g_listScroll + i < (int)g_rules.size(); ++i) {
            int idx = g_listScroll + i;
            const Rule& r = g_rules[idx];
            RECT row = { 0, HEAD_H + i * ROW_H, bodyW, HEAD_H + (i + 1) * ROW_H };
            COLORREF bg = (idx == g_listSel) ? CLR_ROW_SEL
                : (idx == g_listHover ? CLR_ROW_HOVER
                   : ((idx % 2) ? CLR_ROW_ALT : CLR_CARD));
            HBRUSH rb = CreateSolidBrush(bg);
            FillRect(hdc, &row, rb); DeleteObject(rb);
            int cy = (row.top + row.bottom) / 2;
            DrawDot(hdc, 19, cy, r.enabled ? CLR_OK : CLR_MUTED);
            SetBkMode(hdc, TRANSPARENT);
            SetTextColor(hdc, r.enabled ? CLR_OK : CLR_MUTED);
            HFONT of2 = (HFONT)SelectObject(hdc, g_hFontSmall);
            RECT st = { 32, row.top, col1 - 4, row.bottom };
            DrawTextR(hdc, r.enabled ? L"启用" : L"停用", -1, &st,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            SetTextColor(hdc, CLR_TEXT);
            RECT dm = { col1 + 12, row.top, col2 - 8, row.bottom };
            HFONT of3 = (HFONT)SelectObject(hdc, g_hFont);
            DrawTextR(hdc, r.domain.c_str(), -1, &dm,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            bool viaUp = r.mode.compare(0, 6, L"proxy=") == 0;
            RECT pill = { col2 + 12, row.top + 7, std::min(col2 + 128, bodyW - 10), row.bottom - 7 };
            DrawPill(hdc, pill, viaUp ? L"上游代理" : L"TLS 择优",
                viaUp ? CLR_WARN : CLR_ACCENT);
            SelectObject(hdc, of2); SelectObject(hdc, of3);
            HPEN lp = CreatePen(PS_SOLID, 1, CLR_ROW_LINE);
            HPEN olp = (HPEN)SelectObject(hdc, lp);
            MoveToEx(hdc, 0, row.bottom - 1, nullptr);
            LineTo(hdc, bodyW, row.bottom - 1);
            SelectObject(hdc, olp); DeleteObject(lp);
        }
        if (maxScr > 0) {
            RECT tr = { bodyW, HEAD_H, rc.right, rc.bottom };
            DrawScrollBar(hdc, tr, (int)g_rules.size(), g_listScroll, maxScr, ROW_H, HEAD_H);
        }
        BitBlt(hdcReal, 0, 0, rc.right, rc.bottom, hdc, 0, 0, SRCCOPY);
        SelectObject(hdc, hOldBmp);
        DeleteObject(hBmp);
        DeleteDC(hdc);
        EndPaint(hwnd, &ps);
        return 0;
    }
    if (msg == WM_MOUSEWHEEL) {
        int delta = GET_WHEEL_DELTA_WPARAM(wParam);
        g_listScroll = std::max(0, std::min(g_listScroll - (delta > 0 ? 2 : -2), maxScr));
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    }
    if (msg == WM_MOUSEMOVE) {
        int x = GET_X_LPARAM(lParam), y = GET_Y_LPARAM(lParam);
        RECT rc; GetClientRect(hwnd, &rc);
        int hover = -1;
        if (y >= HEAD_H && x < rc.right - SCROLL_W) {
            int i = g_listScroll + (y - HEAD_H) / ROW_H;
            if (i >= 0 && i < (int)g_rules.size()) hover = i;
        }
        if (hover != g_listHover) {
            g_listHover = hover;
            TRACKMOUSEEVENT tme = {};
            tme.cbSize = sizeof(tme); tme.dwFlags = TME_LEAVE; tme.hwndTrack = hwnd;
            TrackMouseEvent(&tme);
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }
    if (msg == WM_MOUSELEAVE) { g_listHover = -1; InvalidateRect(hwnd, nullptr, FALSE); return 0; }
    if (msg == WM_LBUTTONDOWN) {
        int x = GET_X_LPARAM(lParam), y = GET_Y_LPARAM(lParam);
        RECT rc; GetClientRect(hwnd, &rc);
        if (x >= rc.right - SCROLL_W && y >= HEAD_H && maxScr > 0) {
            g_listScroll += (y < (HEAD_H + rc.bottom) / 2 ? -3 : 3);
            g_listScroll = std::max(0, std::min(g_listScroll, maxScr));
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }
        if (y < HEAD_H) return 0;
        int idx = g_listScroll + (y - HEAD_H) / ROW_H;
        if (idx < 0 || idx >= (int)g_rules.size()) return 0;
        g_listSel = idx;
        int col1 = (int)std::max<LONG>(92, (rc.right - SCROLL_W) * 92 / 718);
        if (x < col1) {
            g_rules[idx].enabled = !g_rules[idx].enabled;
            SaveRules(); RefreshList();
            SetLog((g_rules[idx].enabled ? L"已启用：" : L"已停用：") + g_rules[idx].domain);
        }
        InvalidateRect(hwnd, nullptr, FALSE);
        SetFocus(hwnd);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

// ---------------------- 自绘网络检测列表 ----------------------
static int MaxDiagScroll()
{
    RECT rc = {};
    if (g_hDiagList) GetClientRect(g_hDiagList, &rc);
    int visible = (rc.bottom - rc.top - HEAD_H) / ROW_H;
    return std::max(0, (int)g_diag.size() - visible);
}

static LRESULT CALLBACK DiagListProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    int maxScr = MaxDiagScroll();
    if (g_diagScroll > maxScr) g_diagScroll = maxScr;
    if (msg == WM_ERASEBKGND) return 1;

    if (msg == WM_PAINT) {
        PAINTSTRUCT ps;
        HDC hdcReal = BeginPaint(hwnd, &ps);
        RECT rc; GetClientRect(hwnd, &rc);
        HDC hdc = CreateCompatibleDC(hdcReal);
        HBITMAP hBmp = CreateCompatibleBitmap(hdcReal,
            (int)std::max<LONG>(1, rc.right), (int)std::max<LONG>(1, rc.bottom));
        HBITMAP hOldBmp = (HBITMAP)SelectObject(hdc, hBmp);
        FillRect(hdc, &rc, g_hCardBrush);
        int bodyW = rc.right - SCROLL_W;
        int c1 = bodyW * 200 / 718, c2 = bodyW * 410 / 718;
        int c3 = bodyW * 545 / 718, c4 = bodyW * 625 / 718;

        RECT hr = { 0, 0, rc.right, HEAD_H };
        HBRUSH hb = CreateSolidBrush(CLR_HEAD);
        FillRect(hdc, &hr, hb); DeleteObject(hb);
        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, CLR_MUTED);
        HFONT of = (HFONT)SelectObject(hdc, g_hFontSmall);
        DrawTextR(hdc, L"加速目标", -1, RECT{ 14, 0, c1, HEAD_H }, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        DrawTextR(hdc, L"域名", -1, RECT{ c1 + 10, 0, c2, HEAD_H }, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        DrawTextR(hdc, L"最佳 IP", -1, RECT{ c2 + 10, 0, c3, HEAD_H }, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        DrawTextR(hdc, L"延迟", -1, RECT{ c3 + 10, 0, c4, HEAD_H }, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        DrawTextR(hdc, L"状态", -1, RECT{ c4 + 10, 0, bodyW, HEAD_H }, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        SelectObject(hdc, of);
        HPEN sep = CreatePen(PS_SOLID, 1, CLR_BORDER);
        HPEN ops = (HPEN)SelectObject(hdc, sep);
        MoveToEx(hdc, 0, HEAD_H - 1, nullptr);
        LineTo(hdc, rc.right, HEAD_H - 1);
        SelectObject(hdc, ops); DeleteObject(sep);

        int visible = (rc.bottom - rc.top - HEAD_H) / ROW_H;
        for (int i = 0; i < visible && g_diagScroll + i < (int)g_diag.size(); ++i) {
            int idx = g_diagScroll + i;
            const DiagItem& it = g_diag[idx];
            RECT row = { 0, HEAD_H + i * ROW_H, bodyW, HEAD_H + (i + 1) * ROW_H };
            COLORREF bg = (idx == g_diagHover) ? CLR_ROW_HOVER
                : ((idx % 2) ? CLR_ROW_ALT : CLR_CARD);
            HBRUSH rb = CreateSolidBrush(bg);
            FillRect(hdc, &row, rb); DeleteObject(rb);
            int cy = (row.top + row.bottom) / 2;
            COLORREF dot = CLR_MUTED;
            if (it.latency == -2) dot = CLR_ACCENT;
            else if (it.latency > 0) dot = (it.latency < 600) ? CLR_OK : (it.latency < 2000 ? CLR_WARN : CLR_DANGER);
            else if (it.latency == -1) dot = CLR_DANGER;
            DrawDot(hdc, 19, cy, dot);
            SetBkMode(hdc, TRANSPARENT);
            HFONT ofName = (HFONT)SelectObject(hdc, g_hFont);
            SetTextColor(hdc, CLR_TEXT);
            DrawTextR(hdc, it.name.c_str(), -1, RECT{ 32, row.top, c1 - 6, row.bottom },
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            HFONT ofSm = (HFONT)SelectObject(hdc, g_hFontSmall);
            SetTextColor(hdc, CLR_MUTED);
            DrawTextR(hdc, it.domain.c_str(), -1, RECT{ c1 + 10, row.top, c2 - 6, row.bottom },
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            DrawTextR(hdc, it.ip.c_str(), -1, RECT{ c2 + 10, row.top, c3 - 6, row.bottom },
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

            std::wstring lat;
            if (it.latency == -2) lat = L"检测中";
            else if (it.latency < 0) lat = L"超时";
            else lat = std::to_wstring(it.latency) + L" ms";
            SetTextColor(hdc, dot);
            DrawTextR(hdc, lat.c_str(), -1, RECT{ c3 + 10, row.top, c4 - 6, row.bottom },
                DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            SetTextColor(hdc, it.latency == -2 ? CLR_ACCENT : (it.latency < 0 ? CLR_DANGER : CLR_MUTED));
            DrawTextR(hdc, it.status.c_str(), -1, RECT{ c4 + 10, row.top, bodyW - 6, row.bottom },
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            SelectObject(hdc, ofName); SelectObject(hdc, ofSm);

            HPEN lp = CreatePen(PS_SOLID, 1, CLR_ROW_LINE);
            HPEN olp = (HPEN)SelectObject(hdc, lp);
            MoveToEx(hdc, 0, row.bottom - 1, nullptr);
            LineTo(hdc, bodyW, row.bottom - 1);
            SelectObject(hdc, olp); DeleteObject(lp);
        }
        if (maxScr > 0) {
            RECT tr = { bodyW, HEAD_H, rc.right, rc.bottom };
            DrawScrollBar(hdc, tr, (int)g_diag.size(), g_diagScroll, maxScr, ROW_H, HEAD_H);
        }
        BitBlt(hdcReal, 0, 0, rc.right, rc.bottom, hdc, 0, 0, SRCCOPY);
        SelectObject(hdc, hOldBmp);
        DeleteObject(hBmp);
        DeleteDC(hdc);
        EndPaint(hwnd, &ps);
        return 0;
    }
    if (msg == WM_MOUSEWHEEL) {
        int delta = GET_WHEEL_DELTA_WPARAM(wParam);
        g_diagScroll = std::max(0, std::min(g_diagScroll - (delta > 0 ? 2 : -2), maxScr));
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    }
    if (msg == WM_MOUSEMOVE) {
        int x = GET_X_LPARAM(lParam), y = GET_Y_LPARAM(lParam);
        RECT rc; GetClientRect(hwnd, &rc);
        int hover = -1;
        if (y >= HEAD_H && x < rc.right - SCROLL_W) {
            int i = g_diagScroll + (y - HEAD_H) / ROW_H;
            if (i >= 0 && i < (int)g_diag.size()) hover = i;
        }
        if (hover != g_diagHover) {
            g_diagHover = hover;
            TRACKMOUSEEVENT tme = {};
            tme.cbSize = sizeof(tme); tme.dwFlags = TME_LEAVE; tme.hwndTrack = hwnd;
            TrackMouseEvent(&tme);
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }
    if (msg == WM_MOUSELEAVE) { g_diagHover = -1; InvalidateRect(hwnd, nullptr, FALSE); return 0; }
    if (msg == WM_LBUTTONDOWN) {
        int x = GET_X_LPARAM(lParam), y = GET_Y_LPARAM(lParam);
        RECT rc; GetClientRect(hwnd, &rc);
        if (x >= rc.right - SCROLL_W && y >= HEAD_H && maxScr > 0) {
            g_diagScroll += (y < (HEAD_H + rc.bottom) / 2 ? -3 : 3);
            g_diagScroll = std::max(0, std::min(g_diagScroll, maxScr));
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }
        if (y < HEAD_H) return 0;
        int idx = g_diagScroll + (y - HEAD_H) / ROW_H;
        if (idx < 0 || idx >= (int)g_diag.size()) return 0;
        StartDiagOne(idx);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

// ---------------------- 自绘流量明细列表 ----------------------
static int MaxFlowScroll()
{
    RECT rc = {};
    if (g_hFlowList) GetClientRect(g_hFlowList, &rc);
    int visible = (rc.bottom - rc.top - HEAD_H) / ROW_H;
    return std::max(0, (int)g_flowRows.size() - visible);
}

static LRESULT CALLBACK FlowListProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    int maxScr = MaxFlowScroll();
    if (g_flowScroll > maxScr) g_flowScroll = maxScr;
    if (msg == WM_ERASEBKGND) return 1;

    if (msg == WM_PAINT) {
        PAINTSTRUCT ps;
        HDC hdcReal = BeginPaint(hwnd, &ps);
        RECT rc; GetClientRect(hwnd, &rc);
        HDC hdc = CreateCompatibleDC(hdcReal);
        HBITMAP hBmp = CreateCompatibleBitmap(hdcReal,
            (int)std::max<LONG>(1, rc.right), (int)std::max<LONG>(1, rc.bottom));
        HBITMAP hOldBmp = (HBITMAP)SelectObject(hdc, hBmp);
        FillRect(hdc, &rc, g_hCardBrush);
        int bodyW = rc.right - SCROLL_W;
        int c1 = bodyW * 48 / 100;
        int c2 = c1 + (bodyW - c1) * 22 / 100;
        int c3 = c2 + (bodyW - c2) / 2;

        RECT hr = { 0, 0, rc.right, HEAD_H };
        HBRUSH hb = CreateSolidBrush(CLR_HEAD);
        FillRect(hdc, &hr, hb); DeleteObject(hb);
        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, CLR_MUTED);
        HFONT of = (HFONT)SelectObject(hdc, g_hFontSmall);
        DrawTextR(hdc, L"域名", -1, RECT{ 14, 0, c1, HEAD_H }, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        DrawTextR(hdc, L"连接", -1, RECT{ c1 + 10, 0, c2, HEAD_H }, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        DrawTextR(hdc, L"下行", -1, RECT{ c2 + 10, 0, c3, HEAD_H }, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        DrawTextR(hdc, L"上行", -1, RECT{ c3 + 10, 0, bodyW, HEAD_H }, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        SelectObject(hdc, of);
        HPEN sep = CreatePen(PS_SOLID, 1, CLR_BORDER);
        HPEN ops = (HPEN)SelectObject(hdc, sep);
        MoveToEx(hdc, 0, HEAD_H - 1, nullptr); LineTo(hdc, rc.right, HEAD_H - 1);
        SelectObject(hdc, ops); DeleteObject(sep);

        int visible = (rc.bottom - rc.top - HEAD_H) / ROW_H;
        for (int i = 0; i < visible && g_flowScroll + i < (int)g_flowRows.size(); ++i) {
            int idx = g_flowScroll + i;
            const FlowRow& r = g_flowRows[idx];
            RECT row = { 0, HEAD_H + i * ROW_H, bodyW, HEAD_H + (i + 1) * ROW_H };
            COLORREF bg = (idx == g_flowHover) ? CLR_ROW_HOVER : ((idx % 2) ? CLR_ROW_ALT : CLR_CARD);
            HBRUSH rb = CreateSolidBrush(bg);
            FillRect(hdc, &row, rb); DeleteObject(rb);
            int cy = (row.top + row.bottom) / 2;
            DrawDot(hdc, 19, cy, CLR_ACCENT);
            SetBkMode(hdc, TRANSPARENT);
            HFONT ofName = (HFONT)SelectObject(hdc, g_hFont);
            SetTextColor(hdc, CLR_TEXT);
            DrawTextR(hdc, r.host.c_str(), -1, RECT{ 32, row.top, c1 - 6, row.bottom },
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            HFONT ofSm = (HFONT)SelectObject(hdc, g_hFontSmall);
            SetTextColor(hdc, CLR_MUTED);
            DrawTextR(hdc, std::to_wstring(r.conns).c_str(), -1, RECT{ c1 + 10, row.top, c2 - 6, row.bottom },
                DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            SetTextColor(hdc, CLR_OK);
            DrawTextR(hdc, FormatBytes(r.down).c_str(), -1, RECT{ c2 + 10, row.top, c3 - 6, row.bottom },
                DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            SetTextColor(hdc, CLR_ACCENT);
            DrawTextR(hdc, FormatBytes(r.up).c_str(), -1, RECT{ c3 + 10, row.top, bodyW - 6, row.bottom },
                DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            SelectObject(hdc, ofName); SelectObject(hdc, ofSm);
            HPEN lp = CreatePen(PS_SOLID, 1, CLR_ROW_LINE);
            HPEN olp = (HPEN)SelectObject(hdc, lp);
            MoveToEx(hdc, 0, row.bottom - 1, nullptr); LineTo(hdc, bodyW, row.bottom - 1);
            SelectObject(hdc, olp); DeleteObject(lp);
        }
        if (maxScr > 0) {
            RECT tr = { bodyW, HEAD_H, rc.right, rc.bottom };
            DrawScrollBar(hdc, tr, (int)g_flowRows.size(), g_flowScroll, maxScr, ROW_H, HEAD_H);
        }
        BitBlt(hdcReal, 0, 0, rc.right, rc.bottom, hdc, 0, 0, SRCCOPY);
        SelectObject(hdc, hOldBmp); DeleteObject(hBmp); DeleteDC(hdc);
        EndPaint(hwnd, &ps);
        return 0;
    }
    if (msg == WM_MOUSEWHEEL) {
        int delta = GET_WHEEL_DELTA_WPARAM(wParam);
        g_flowScroll = std::max(0, std::min(g_flowScroll - (delta > 0 ? 2 : -2), maxScr));
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    }
    if (msg == WM_MOUSEMOVE) {
        int x = GET_X_LPARAM(lParam), y = GET_Y_LPARAM(lParam);
        RECT rc; GetClientRect(hwnd, &rc);
        int hover = -1;
        if (y >= HEAD_H && x < rc.right - SCROLL_W) {
            int i = g_flowScroll + (y - HEAD_H) / ROW_H;
            if (i >= 0 && i < (int)g_flowRows.size()) hover = i;
        }
        if (hover != g_flowHover) {
            g_flowHover = hover;
            TRACKMOUSEEVENT tme = {};
            tme.cbSize = sizeof(tme); tme.dwFlags = TME_LEAVE; tme.hwndTrack = hwnd;
            TrackMouseEvent(&tme);
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }
    if (msg == WM_MOUSELEAVE) { g_flowHover = -1; InvalidateRect(hwnd, nullptr, FALSE); return 0; }
    if (msg == WM_LBUTTONDOWN) {
        int x = GET_X_LPARAM(lParam), y = GET_Y_LPARAM(lParam);
        RECT rc; GetClientRect(hwnd, &rc);
        if (x >= rc.right - SCROLL_W && y >= HEAD_H && maxScr > 0) {
            g_flowScroll += (y < (HEAD_H + rc.bottom) / 2 ? -3 : 3);
            g_flowScroll = std::max(0, std::min(g_flowScroll, maxScr));
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

// ---------------------- 主窗口 ----------------------
static void ApplyLayout(HWND hwnd)
{
    auto move = [](HWND c, const RECT& r) {
        if (c) MoveWindow(c, r.left, r.top, (int)std::max<LONG>(1, r.right - r.left),
                          (int)std::max<LONG>(1, r.bottom - r.top), FALSE);
    };
    move(g_hRuleList, g_L.ruleList);
    move(g_hDiagList, g_L.diagList);
    move(g_hFlowList, g_L.flowList);
    move(g_hEditDomain, g_L.editDomain);
    move(g_hEditMode, g_L.editMode);
    int ids[6] = { IDC_BTN_TOGGLE, IDC_BTN_DELETE, IDC_BTN_RELOAD, IDC_BTN_RESET,
                   IDC_BTN_TEST, IDC_BTN_OPENRULE };
    for (int i = 0; i < 6; ++i) move(GetDlgItem(hwnd, ids[i]), g_L.svcBtn[i]);
    move(GetDlgItem(hwnd, IDC_BTN_ADD), g_L.addBtn);
    move(GetDlgItem(hwnd, IDC_BTN_START), g_L.btnStart);
    move(GetDlgItem(hwnd, IDC_BTN_THEME), g_L.btnTheme);
    int diagIds[4] = { IDC_BTN_DIAG_ALL, IDC_BTN_DIAG_REFRESH, IDC_BTN_OPENHOSTS, IDC_BTN_FIXHOSTS };
    for (int i = 0; i < 4; ++i) move(GetDlgItem(hwnd, diagIds[i]), g_L.diagBtn[i]);
    move(GetDlgItem(hwnd, IDC_BTN_FLOW_CLEAR), g_L.flowBtn[0]);
    move(GetDlgItem(hwnd, IDC_BTN_FLOW_PAUSE), g_L.flowBtn[1]);
}

static void SetTab(int t)
{
    g_tab = t;
    bool svc = (t == 0), diag = (t == 1), flow = (t == 2);
    if (g_hRuleList) ShowWindow(g_hRuleList, svc ? SW_SHOW : SW_HIDE);
    if (g_hDiagList) ShowWindow(g_hDiagList, diag ? SW_SHOW : SW_HIDE);
    if (g_hFlowList) ShowWindow(g_hFlowList, flow ? SW_SHOW : SW_HIDE);
    int svcIds[] = { IDC_BTN_TOGGLE, IDC_BTN_DELETE, IDC_BTN_RELOAD, IDC_BTN_RESET,
                     IDC_BTN_TEST, IDC_BTN_OPENRULE, IDC_BTN_ADD, IDC_EDIT_DOMAIN, IDC_EDIT_MODE };
    int diagIds[] = { IDC_BTN_DIAG_ALL, IDC_BTN_DIAG_REFRESH, IDC_BTN_OPENHOSTS, IDC_BTN_FIXHOSTS };
    int flowIds[] = { IDC_BTN_FLOW_CLEAR, IDC_BTN_FLOW_PAUSE };
    for (int id : svcIds) if (HWND c = GetDlgItem(g_hMainHwnd, id)) ShowWindow(c, svc ? SW_SHOW : SW_HIDE);
    for (int id : diagIds) if (HWND c = GetDlgItem(g_hMainHwnd, id)) ShowWindow(c, diag ? SW_SHOW : SW_HIDE);
    for (int id : flowIds) if (HWND c = GetDlgItem(g_hMainHwnd, id)) ShowWindow(c, flow ? SW_SHOW : SW_HIDE);
    if (svc) SetLog(g_lastLog, g_logError);
    else if (diag) SetLog(g_hostsWarn ? L"hosts 残留且 443 无监听" : L"点击“全部检测”或任意行重测", g_hostsWarn);
    InvalidateRect(g_hMainHwnd, nullptr, FALSE);
}

// 关闭窗口 = 收起到托盘：加速与流量统计继续在后台运行，真正退出只走托盘菜单“退出”
static void HideToTray(HWND hwnd)
{
    ShowWindow(hwnd, SW_HIDE);
    if (!g_trayHintShown && g_nid.hWnd == hwnd) {
        g_trayHintShown = true;
        NOTIFYICONDATAW t = g_nid;
        t.uFlags = NIF_INFO;
        t.dwInfoFlags = NIIF_INFO;
        wcscpy_s(t.szInfoTitle, L"GitHub 加速");
        wcscpy_s(t.szInfo, L"窗口已关闭，加速仍在后台运行。左键单击托盘图标可重新打开，右键菜单可退出。");
        Shell_NotifyIconW(NIM_MODIFY, &t);
    }
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    switch (msg)
    {
    case WM_CREATE:
    {
        HINSTANCE hInst = ((LPCREATESTRUCT)lParam)->hInstance;
        LoadTheme();
        g_hBgBrush = CreateSolidBrush(CLR_BG);
        g_hCardBrush = CreateSolidBrush(CLR_CARD);
        g_hFont = CreateFontW(-15, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
            DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"微软雅黑");
        g_hFontTitle = CreateFontW(-22, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
            DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"微软雅黑");
        g_hFontSmall = CreateFontW(-13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
            DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"微软雅黑");

        RECT crc = {}; GetClientRect(hwnd, &crc);
        ComputeLayout(crc.right, crc.bottom);
        auto rw = [](const RECT& r) -> int { return (int)std::max<LONG>(1, r.right - r.left); };
        auto rh = [](const RECT& r) -> int { return (int)std::max<LONG>(1, r.bottom - r.top); };

        g_hRuleList = CreateWindowExW(0, L"GitHubAccelRuleList", nullptr,
            WS_CHILD | WS_VISIBLE | WS_TABSTOP, g_L.ruleList.left, g_L.ruleList.top,
            rw(g_L.ruleList), rh(g_L.ruleList), hwnd, nullptr, hInst, nullptr);
        g_hDiagList = CreateWindowExW(0, L"GitHubAccelDiagList", nullptr,
            WS_CHILD | WS_TABSTOP, g_L.diagList.left, g_L.diagList.top,
            rw(g_L.diagList), rh(g_L.diagList), hwnd, nullptr, hInst, nullptr);
        g_hFlowList = CreateWindowExW(0, L"GitHubAccelFlowList", nullptr,
            WS_CHILD | WS_TABSTOP, g_L.flowList.left, g_L.flowList.top,
            rw(g_L.flowList), rh(g_L.flowList), hwnd, nullptr, hInst, nullptr);

        auto makeButton = [&](int id, const wchar_t* text, const RECT& r) {
            HWND ctrl = CreateWindowExW(0, L"BUTTON", text,
                WS_CHILD | WS_VISIBLE | BS_OWNERDRAW | WS_TABSTOP,
                r.left, r.top, rw(r), rh(r), hwnd, (HMENU)(INT_PTR)id, hInst, nullptr);
            SendMessageW(ctrl, WM_SETFONT, (WPARAM)g_hFont, TRUE);
            if (ctrl) {
                if (!g_btnOldProc)
                    g_btnOldProc = (WNDPROC)GetWindowLongPtrW(ctrl, GWLP_WNDPROC);
                SetWindowLongPtrW(ctrl, GWLP_WNDPROC, (LONG_PTR)OwnerBtnProc);
            }
            return ctrl;
        };
        g_hBtnStart = makeButton(IDC_BTN_START, L"启动加速", g_L.btnStart);
        makeButton(IDC_BTN_THEME,    L"深色模式", g_L.btnTheme);
        makeButton(IDC_BTN_TOGGLE,   L"启停选中", g_L.svcBtn[0]);
        makeButton(IDC_BTN_DELETE,   L"删除选中", g_L.svcBtn[1]);
        makeButton(IDC_BTN_RELOAD,   L"重载规则", g_L.svcBtn[2]);
        makeButton(IDC_BTN_RESET,    L"恢复默认", g_L.svcBtn[3]);
        makeButton(IDC_BTN_TEST,     L"端到端自检", g_L.svcBtn[4]);
        makeButton(IDC_BTN_OPENRULE, L"编辑 rules.txt", g_L.svcBtn[5]);

        g_hEditDomain = CreateWindowExW(0, L"EDIT", nullptr,
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
            g_L.editDomain.left, g_L.editDomain.top, rw(g_L.editDomain), rh(g_L.editDomain),
            hwnd, (HMENU)(INT_PTR)IDC_EDIT_DOMAIN, hInst, nullptr);
        g_hEditMode = CreateWindowExW(0, L"EDIT", L"auto",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
            g_L.editMode.left, g_L.editMode.top, rw(g_L.editMode), rh(g_L.editMode),
            hwnd, (HMENU)(INT_PTR)IDC_EDIT_MODE, hInst, nullptr);
        SendMessageW(g_hEditDomain, WM_SETFONT, (WPARAM)g_hFont, TRUE);
        SendMessageW(g_hEditMode, WM_SETFONT, (WPARAM)g_hFont, TRUE);
        makeButton(IDC_BTN_ADD, L"添加规则", g_L.addBtn);

        makeButton(IDC_BTN_DIAG_ALL,    L"全部检测", g_L.diagBtn[0]);
        makeButton(IDC_BTN_DIAG_REFRESH,L"刷新缓存", g_L.diagBtn[1]);
        makeButton(IDC_BTN_OPENHOSTS,   L"打开 hosts", g_L.diagBtn[2]);
        makeButton(IDC_BTN_FIXHOSTS,    L"还原 hosts", g_L.diagBtn[3]);
        makeButton(IDC_BTN_FLOW_CLEAR,  L"清空统计", g_L.flowBtn[0]);
        makeButton(IDC_BTN_FLOW_PAUSE,  L"暂停曲线", g_L.flowBtn[1]);

        memset(&g_nid, 0, sizeof(g_nid));
        g_nid.cbSize = sizeof(g_nid);
        g_nid.hWnd = hwnd; g_nid.uID = 1;
        g_nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
        g_nid.uCallbackMessage = WM_APP_TRAY;
        g_nid.hIcon = (HICON)LoadImageW(hInst, MAKEINTRESOURCEW(IDI_APPICON),
            IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR);
        if (!g_nid.hIcon) g_nid.hIcon = g_hAppIcon;
        wcscpy_s(g_nid.szTip, L"GitHub 加速 · 已停止");
        Shell_NotifyIconW(NIM_ADD, &g_nid);

        InitializeCriticalSection(&g_ruleCs);
        InitializeCriticalSection(&g_dnsCs);
        InitializeCriticalSection(&g_diagCs);
        InitializeCriticalSection(&g_flowCs);
        SetTimer(hwnd, 1, 1000, nullptr);
        LoadRules();
        ApplyTheme(hwnd);
        RefreshList();
        SetTab(0);
        CleanStaleHosts();
        CheckHostsResidue();
        return 0;
    }

    case WM_CTLCOLOREDIT:
        SetTextColor((HDC)wParam, CLR_TEXT);
        SetBkMode((HDC)wParam, OPAQUE);
        SetBkColor((HDC)wParam, CLR_CARD);
        return (LRESULT)g_hCardBrush;

    case WM_DRAWITEM:
    {
        DRAWITEMSTRUCT* p = (DRAWITEMSTRUCT*)lParam;
        int id = p->CtlID;
        int kind = 0;
        if (id == IDC_BTN_START) kind = g_accelRun.load() ? 3 : 2;
        else if (id == IDC_BTN_ADD || id == IDC_BTN_DIAG_ALL) kind = 4;
        else if (id == IDC_BTN_FIXHOSTS) kind = 1;
        else if (id == IDC_BTN_OPENHOSTS) kind = 5;
        else if (id == IDC_BTN_THEME) kind = 5;
        else if (id == IDC_BTN_FLOW_CLEAR || id == IDC_BTN_FLOW_PAUSE) kind = 5;
        DrawOwnerButton(p, kind);
        return TRUE;
    }

    case WM_APP_LOG:
    {
        auto* m = reinterpret_cast<LogMsg*>(lParam);
        if (m) { SetLog(m->text, m->isError); delete m; }
        return 0;
    }

    case WM_APP_DIAG:
    {
        int hint = (int)wParam;
        auto* r = reinterpret_cast<DiagResult*>(lParam);
        // 过期轮次的结果（检测已取消 / 已重新开始 / 加速状态已切换）直接丢弃
        if (r && r->gen != g_diagGen.load()) { delete r; return 0; }
        int idx = -1;
        if (r) {
            EnterCriticalSection(&g_diagCs);
            if (hint >= 0 && hint < (int)g_diag.size() && g_diag[hint].domain == r->domain) idx = hint;
            else for (int i = 0; i < (int)g_diag.size(); ++i)
                if (g_diag[i].domain == r->domain) { idx = i; break; }
            if (idx >= 0) {
                g_diag[idx].ip = r->ip;
                g_diag[idx].status = r->status;
                g_diag[idx].latency = r->latency;
            }
            LeaveCriticalSection(&g_diagCs);
            delete r;
        }
        if (idx >= 0) {
            bool allDone = true;
            int ok = 0, sum = 0, cnt = 0;
            for (const auto& it : g_diag) {
                if (it.latency == -2) allDone = false;
                if (it.latency > 0) { ++ok; sum += it.latency; ++cnt; }
            }
            if (allDone && g_diagRunning.load()) {
                g_diagRunning.store(false);
                SetLog(g_hostsWarn
                    ? L"hosts 残留且 443 无监听，请点“还原 hosts”"
                    : L"完成：通过 " + std::to_wstring(ok) + L"/" + std::to_wstring(g_diag.size())
                      + (cnt ? L" · 平均 " + std::to_wstring(sum / cnt) + L" ms" : L""),
                    ok == 0);
                InvalidateRect(g_hDiagList, nullptr, FALSE);
            } else if (g_hDiagList) {
                RECT crc = {};
                GetClientRect(g_hDiagList, &crc);
                int visible = (crc.bottom - crc.top - HEAD_H) / ROW_H;
                if (idx >= g_diagScroll && idx < g_diagScroll + visible) {
                    int r = idx - g_diagScroll;
                    RECT rr = { 0, HEAD_H + r * ROW_H, crc.right - SCROLL_W, HEAD_H + (r + 1) * ROW_H };
                    InvalidateRect(g_hDiagList, &rr, FALSE);
                }
            }
            InvalidateRect(hwnd, &g_L.summary, FALSE);
        }
        return 0;
    }

    case WM_LBUTTONDOWN:
    {
        int x = GET_X_LPARAM(lParam), y = GET_Y_LPARAM(lParam);
        if (y >= 100 && y < 136) {
            for (int i = 0; i < 3; ++i)
                if (x >= g_L.tab[i].left && x < g_L.tab[i].right) { SetTab(i); return 0; }
            return 0;
        }
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    case WM_COMMAND:
    {
        int id = LOWORD(wParam);
        int sel = (g_listSel >= 0 && g_listSel < (int)g_rules.size()) ? g_listSel : -1;
        if (id == ID_TRAY_SHOW) {
            ShowWindow(hwnd, SW_RESTORE); SetForegroundWindow(hwnd);
        } else if (id == ID_TRAY_RELOAD) {
            LoadRules(); RefreshList();
            SetLog(L"已从 rules.txt 重载规则：" + std::to_wstring(g_rules.size()) + L" 条");
        } else if (id == ID_TRAY_EXIT) {
            DestroyWindow(hwnd);
        } else if (id == IDC_BTN_ADD) {
            wchar_t bufD[256] = {}, bufM[128] = {};
            GetWindowTextW(g_hEditDomain, bufD, 256);
            GetWindowTextW(g_hEditMode, bufM, 128);
            std::wstring domain = Lower(Trim(bufD));
            std::wstring mode = Lower(Trim(bufM));
            if (mode.empty()) mode = L"auto";
            if (!IsAsciiDomain(domain) || domain[0] == L'.') {
                SetLog(L"请输入合法域名，例如 example.com 或 *.example.com", true);
            } else {
                bool exists = false;
                for (const auto& r : g_rules)
                    if (r.domain == domain) { exists = true; break; }
                if (exists) SetLog(L"规则已存在：" + domain);
                else {
                    g_rules.push_back({ true, domain, mode });
                    g_listSel = (int)g_rules.size() - 1;
                    g_listScroll = MaxRuleScroll();
                    SaveRules(); RefreshList();
                    SetWindowTextW(g_hEditDomain, L"");
                    SetLog(L"已添加并保存：" + domain + L"  (" + mode + L")");
                }
            }
        } else if (id == IDC_BTN_DELETE) {
            if (sel < 0) SetLog(L"请先在列表里选中一条规则");
            else {
                std::wstring d = g_rules[sel].domain;
                g_rules.erase(g_rules.begin() + sel);
                g_listSel = std::max(0, std::min(g_listSel, (int)g_rules.size() - 1));
                SaveRules(); RefreshList();
                SetLog(L"已删除：" + d);
            }
        } else if (id == IDC_BTN_TOGGLE) {
            if (sel < 0) SetLog(L"请先在列表里选中一条规则");
            else {
                g_rules[sel].enabled = !g_rules[sel].enabled;
                SaveRules(); RefreshList();
                SetLog((g_rules[sel].enabled ? L"已启用：" : L"已停用：") + g_rules[sel].domain);
            }
        } else if (id == IDC_BTN_RELOAD) {
            LoadRules(); RefreshList();
            SetLog(L"已重载 " + std::to_wstring(g_rules.size()) + L" 条规则；若正在加速请重启加速以更新 hosts");
        } else if (id == IDC_BTN_RESET) {
            g_rules = DefaultRules(); g_listSel = 0; g_listScroll = 0;
            SaveRules(); RefreshList();
            SetLog(L"已恢复内置默认规则");
        } else if (id == IDC_BTN_START) {
            if (g_accelRun.load()) StopAccel();
            else StartAccel(hwnd);
            UpdateStatus();
        } else if (id == IDC_BTN_TEST) {
            StartDiagAll();
            SetTab(1);
        } else if (id == IDC_BTN_OPENRULE) {
            ShellExecuteW(hwnd, L"open", GetRulesPath().c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        } else if (id == IDC_BTN_DIAG_ALL) {
            StartDiagAll();
        } else if (id == IDC_BTN_DIAG_REFRESH) {
            ClearDnsCache();
            StartDiagAll();
        } else if (id == IDC_BTN_OPENHOSTS) {
            // 用记事本打开系统 hosts；非管理员时通过 UAC 提权，保证改完能保存
            const wchar_t* verb = IsAdmin() ? L"open" : L"runas";
            HINSTANCE r = ShellExecuteW(hwnd, verb, L"notepad.exe",
                GetHostsPath().c_str(), nullptr, SW_SHOWNORMAL);
            if ((INT_PTR)r <= 32) {
                // 用户取消了 UAC 或提权失败：退回普通方式打开（只读查看）
                HINSTANCE r2 = ShellExecuteW(hwnd, L"open", GetHostsPath().c_str(),
                    nullptr, nullptr, SW_SHOWNORMAL);
                if ((INT_PTR)r2 <= 32) {
                    SetLog(L"无法打开 hosts 文件：" + GetHostsPath(), true);
                    return 0;
                }
                SetLog(L"已打开 hosts（未提权，可能无法保存；需要写入请重开并允许 UAC）");
            } else {
                SetLog(L"已打开 hosts；手动改动后请重启加速或点“还原 hosts”");
            }
        } else if (id == IDC_BTN_FIXHOSTS) {
            if (!IsAdmin()) {
                ElevateAndRestart(hwnd);
            } else {
                bool wasRunning = g_accelRun.load();
                std::wstring msg = L"确定要还原 hosts 吗？\n\n";
                msg += L"将清除本程序与 Steam++ 等工具写入的 127.0.0.x 映射，并恢复到最初的 hosts 基线。";
                if (wasRunning) msg += L"\n\n当前正在加速，确认后会先停止加速。";
                msg += L"\n\n此操作不可撤销，还原后需要重新点击“启动加速”。";
                int ret = MessageBoxW(hwnd, msg.c_str(), L"还原 hosts 确认",
                    MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2);
                if (ret != IDYES) {
                    SetLog(L"已取消还原 hosts，未做改动");
                    return 0;
                }
                if (wasRunning) StopAccel();
                RestoreHosts(L"已还原 hosts 原始基线，清除 Steam++ / 本程序残留", true);
                g_hostsWarn = false;
                UpdateStatus();
                InvalidateRect(hwnd, nullptr, FALSE);
            }
        } else if (id == IDC_BTN_THEME) {
            g_theme = g_theme ? 0 : 1;
            SaveTheme();
            ApplyTheme(hwnd);
        } else if (id == IDC_BTN_FLOW_CLEAR) {
            ResetFlowStats();
            SetLog(L"流量统计已清零");
            InvalidateRect(hwnd, nullptr, FALSE);
        } else if (id == IDC_BTN_FLOW_PAUSE) {
            g_flowPaused = !g_flowPaused;
            SetWindowTextW(GetDlgItem(hwnd, IDC_BTN_FLOW_PAUSE),
                g_flowPaused ? L"恢复曲线" : L"暂停曲线");
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }

    case WM_APP_GRACEFUL_EXIT:
        // 新启动的实例在防双开弹窗里选择了“关闭旧程序并启动新进程”：走标准退出路径
        g_reallyExit = true;
        DestroyWindow(hwnd);
        return 0;

    case WM_APP_TRAY:
        if (lParam == WM_LBUTTONUP) {
            ShowWindow(hwnd, SW_RESTORE); SetForegroundWindow(hwnd);
        } else if (lParam == WM_RBUTTONUP) {
            HMENU menu = CreatePopupMenu();
            AppendMenuW(menu, MF_STRING, ID_TRAY_SHOW, L"显示窗口");
            AppendMenuW(menu, MF_STRING, ID_TRAY_RELOAD, L"重载规则");
            AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
            AppendMenuW(menu, MF_STRING, ID_TRAY_EXIT, L"退出");
            POINT pt; GetCursorPos(&pt);
            SetForegroundWindow(hwnd);
            int cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY,
                pt.x, pt.y, 0, hwnd, nullptr);
            PostMessageW(hwnd, WM_NULL, 0, 0);
            if (cmd == ID_TRAY_SHOW) { ShowWindow(hwnd, SW_RESTORE); SetForegroundWindow(hwnd); }
            else if (cmd == ID_TRAY_RELOAD) {
                LoadRules(); RefreshList();
                SetLog(L"已从托盘重载规则");
            } else if (cmd == ID_TRAY_EXIT) {
                g_reallyExit = true;   // 托盘“退出”才真正结束进程（停止加速、还原 hosts）
                DestroyWindow(hwnd);
            }
            DestroyMenu(menu);
        }
        return 0;

    case WM_GETMINMAXINFO:
    {
        MINMAXINFO* mm = (MINMAXINFO*)lParam;
        RECT minrc = { 0, 0, DESIGN_W, DESIGN_H };
        AdjustWindowRectEx(&minrc, GetWindowLongW(hwnd, GWL_STYLE), FALSE,
            GetWindowLongW(hwnd, GWL_EXSTYLE));
        mm->ptMinTrackSize.x = minrc.right - minrc.left;
        mm->ptMinTrackSize.y = minrc.bottom - minrc.top;
        return 0;
    }

    case WM_CLOSE:
        if (g_reallyExit) { DestroyWindow(hwnd); return 0; }
        HideToTray(hwnd);
        return 0;

    case WM_SIZE:
        if (wParam == SIZE_MINIMIZED) return 0;   // 最小化按钮：正常最小化到任务栏，不再收起隐藏
        ComputeLayout(LOWORD(lParam), HIWORD(lParam));
        ApplyLayout(hwnd);
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;

    case WM_TIMER:
        if (wParam == 1) {
            SampleFlowStats();
            if (g_tab == 2) {
                // 只重绘会变化的区域（避免整窗重绘引起闪烁），明细列表单独双缓冲刷新
                InvalidateRect(hwnd, &g_L.summary, FALSE);
                for (int i = 0; i < 3; ++i) InvalidateRect(hwnd, &g_L.flowStat[i], FALSE);
                InvalidateRect(hwnd, &g_L.flowChart, FALSE);
                if (g_hFlowList) InvalidateRect(g_hFlowList, nullptr, FALSE);
            }
        }
        return 0;

    case WM_ERASEBKGND:
        return 1;

    case WM_PAINT:
    {
        PAINTSTRUCT ps;
        HDC hdcReal = BeginPaint(hwnd, &ps);
        RECT rc; GetClientRect(hwnd, &rc);
        int w = (int)std::max<LONG>(1, rc.right - rc.left);
        int h = (int)std::max<LONG>(1, rc.bottom - rc.top);
        // 双缓冲：先画到内存位图再一次 BitBlt 到屏幕，避免整窗/局部重绘时闪烁
        HDC hdc = CreateCompatibleDC(hdcReal);
        HBITMAP hBmp = CreateCompatibleBitmap(hdcReal, w, h);
        HBITMAP hOldBmp = (HBITMAP)SelectObject(hdc, hBmp);
        FillRect(hdc, &rc, g_hBgBrush);
        SetBkMode(hdc, TRANSPARENT);

        // 顶栏（统一使用 g_L 布局坐标）
        RECT top = g_L.top;
        DrawCard(hdc, top);
        RECT logo = g_L.logo;
        HBRUSH lb = CreateSolidBrush(CLR_ACCENT);
        HPEN lp = CreatePen(PS_SOLID, 1, CLR_ACCENT);
        HBRUSH olb = (HBRUSH)SelectObject(hdc, lb);
        HPEN olp = (HPEN)SelectObject(hdc, lp);
        RoundRect(hdc, logo.left, logo.top, logo.right, logo.bottom, 10, 10);
        SelectObject(hdc, olb); SelectObject(hdc, olp);
        DeleteObject(lb); DeleteObject(lp);
        SetTextColor(hdc, RGB(255, 255, 255));
        HFONT ofTitle = (HFONT)SelectObject(hdc, g_hFontTitle);
        RECT lt = logo;
        DrawTextR(hdc, L"G", -1, &lt, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        SetTextColor(hdc, CLR_TEXT);
        DrawTextR(hdc, L"GitHub 加速", -1, RECT{ 90, 22, 440, 54 },
            DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        SelectObject(hdc, ofTitle);
        SetTextColor(hdc, CLR_MUTED);
        HFONT ofSm = (HFONT)SelectObject(hdc, g_hFontSmall);
        DrawTextR(hdc, L"hosts + 443 SNI 反代 · 证书校验择优", -1,
            RECT{ 90, 54, g_L.badge.left - 8, 80 },
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

        bool running = g_accelRun.load();
        RECT badge = g_L.badge;
        // 状态只显示圆点 + 文字，不再画灰色底板
        DrawDot(hdc, badge.left + 6, (badge.top + badge.bottom) / 2,
            running ? CLR_OK : (g_hostsWarn ? CLR_DANGER : CLR_MUTED));
        SetTextColor(hdc, running ? CLR_OK : (g_hostsWarn ? CLR_DANGER : CLR_MUTED));
        DrawTextR(hdc, running ? L"运行中" : (g_hostsWarn ? L"hosts 残留" : L"已停止"), -1,
            RECT{ badge.left + 18, badge.top, badge.right, badge.bottom },
            DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        // Tab 栏
        auto drawTab = [&](RECT r, const wchar_t* text, bool active) {
            HBRUSH tb = CreateSolidBrush(active ? CLR_CARD : CLR_BG);
            FillRect(hdc, &r, tb); DeleteObject(tb);
            SetTextColor(hdc, active ? CLR_TEXT : CLR_MUTED);
            HFONT of = (HFONT)SelectObject(hdc, g_hFont);
            DrawTextR(hdc, text, -1, &r, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            SelectObject(hdc, of);
            if (active) {
                HPEN ap = CreatePen(PS_SOLID, 2, CLR_ACCENT);
                HPEN oap = (HPEN)SelectObject(hdc, ap);
                MoveToEx(hdc, r.left, r.bottom - 2, nullptr);
                LineTo(hdc, r.right, r.bottom - 2);
                SelectObject(hdc, oap); DeleteObject(ap);
            }
        };
        drawTab(g_L.tab[0], L"加速服务", g_tab == 0);
        drawTab(g_L.tab[1], L"网络检测", g_tab == 1);
        drawTab(g_L.tab[2], L"流量监控", g_tab == 2);
        if (running) {
            SetTextColor(hdc, CLR_MUTED);
            DrawTextR(hdc, L"127.0.0.x:443", -1,
                RECT{ g_L.tab[2].right + 14, 100, g_L.btnStart.left - 10, 136 },
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        }

        if (g_tab == 0) {
            RECT stat = g_L.stat;
            DrawCard(hdc, stat);
            size_t on = 0;
            for (const auto& r : g_rules) if (r.enabled) ++on;
            std::wstring info = L"规则 " + std::to_wstring(g_rules.size())
                + L"   ·   启用 " + std::to_wstring(on)
                + L"   ·   转发 " + std::to_wstring(InterlockedCompareExchange(&g_connTotal, 0, 0))
                + L" 次";
            SetTextColor(hdc, CLR_MUTED);
            DrawTextR(hdc, info.c_str(), -1, RECT{ 30, stat.top, stat.right - 14, stat.bottom },
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

            DrawCard(hdc, g_L.ruleCard);
            SetTextColor(hdc, CLR_MUTED);
            DrawTextR(hdc, L"新增", -1, g_L.inputLabel,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            HPEN eb = CreatePen(PS_SOLID, 1, CLR_BORDER);
            HPEN oeb = (HPEN)SelectObject(hdc, eb);
            Rectangle(hdc, g_L.editDomain.left, g_L.editDomain.top,
                g_L.editDomain.right, g_L.editDomain.bottom);
            Rectangle(hdc, g_L.editMode.left, g_L.editMode.top,
                g_L.editMode.right, g_L.editMode.bottom);
            SelectObject(hdc, oeb); DeleteObject(eb);

            RECT logCard = g_L.logCard;
            DrawCard(hdc, logCard);
            DrawDot(hdc, 32, (logCard.top + logCard.bottom) / 2,
                g_logError ? CLR_DANGER : (running ? CLR_OK : CLR_ACCENT));
            SetTextColor(hdc, g_logError ? CLR_DANGER : CLR_TEXT);
            DrawTextR(hdc, g_lastLog.c_str(), -1, RECT{ 46, logCard.top, logCard.right - 14, logCard.bottom },
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        } else if (g_tab == 1) {
            int ok = 0, done = 0;
            EnterCriticalSection(&g_diagCs);
            for (const auto& it : g_diag) {
                if (it.latency > 0) ++ok;
                if (it.latency != -2 && it.latency != 0) ++done;
            }
            LeaveCriticalSection(&g_diagCs);
            std::wstring summary = g_hostsWarn
                ? L"hosts 残留且 443 无监听"
                : L"目标 " + std::to_wstring(g_diag.size())
                  + L"   ·   完成 " + std::to_wstring(done)
                  + L"   ·   通过 " + std::to_wstring(ok);
            SetTextColor(hdc, g_hostsWarn ? CLR_DANGER : CLR_MUTED);
            HFONT ofSum = (HFONT)SelectObject(hdc, g_hFontSmall);
            DrawTextR(hdc, summary.c_str(), -1, g_L.summary,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            SelectObject(hdc, ofSum);
            DrawCard(hdc, g_L.diagCard);
        } else {
            // 流量监控页：实时速率、累计流量、60 秒曲线、按域名明细
            SetTextColor(hdc, CLR_MUTED);
            HFONT ofSum = (HFONT)SelectObject(hdc, g_hFontSmall);
            std::wstring flowInfo = running
                ? L"↓ " + FormatBytes(g_flowDownSpeed) + L"/s   ↑ " + FormatBytes(g_flowUpSpeed) + L"/s"
                : L"加速未运行";
            DrawTextR(hdc, flowInfo.c_str(), -1, g_L.summary,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

            const wchar_t* labels[3] = { L"累计下行", L"累计上行", L"转发连接" };
            std::wstring vals[3] = {
                FormatBytes(InterlockedCompareExchange64(&g_flowTotalDown, 0, 0)),
                FormatBytes(InterlockedCompareExchange64(&g_flowTotalUp, 0, 0)),
                std::to_wstring(InterlockedCompareExchange(&g_connTotal, 0, 0))
            };
            for (int i = 0; i < 3; ++i) {
                RECT c = g_L.flowStat[i];
                DrawCard(hdc, c);
                DrawDot(hdc, c.left + 16, (c.top + c.bottom) / 2,
                    i == 0 ? CLR_OK : (i == 1 ? CLR_ACCENT : CLR_WARN));
                SetTextColor(hdc, CLR_MUTED);
                DrawTextR(hdc, labels[i], -1,
                    RECT{ c.left + 30, c.top + 4, c.right - 10, c.top + 22 },
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE);
                SetTextColor(hdc, CLR_TEXT);
                DrawTextR(hdc, vals[i].c_str(), -1,
                    RECT{ c.left + 30, c.top + 22, c.right - 10, c.bottom - 3 },
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            }
            DrawFlowChart(hdc, g_L.flowChart);
            DrawCard(hdc, g_L.flowCard);
            SelectObject(hdc, ofSum);
        }
        SelectObject(hdc, ofSm);
        BitBlt(hdcReal, 0, 0, w, h, hdc, 0, 0, SRCCOPY);
        SelectObject(hdc, hOldBmp);
        DeleteObject(hBmp);
        DeleteDC(hdc);
        EndPaint(hwnd, &ps);
        return 0;
    }

    case WM_QUERYENDSESSION:
        StopAccel();
        return TRUE;

    case WM_DESTROY:
        KillTimer(hwnd, 1);
        StopAccel();
        Shell_NotifyIconW(NIM_DELETE, &g_nid);
        DeleteCriticalSection(&g_ruleCs);
        DeleteCriticalSection(&g_dnsCs);
        DeleteCriticalSection(&g_diagCs);
        DeleteCriticalSection(&g_flowCs);
        DeleteObject(g_hBgBrush);
        DeleteObject(g_hCardBrush);
        DeleteObject(g_hFont);
        DeleteObject(g_hFontTitle);
        DeleteObject(g_hFontSmall);
        WSACleanup();
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

// ---------------------- 单实例：重复启动时的选择与接管 ----------------------
// 把已有实例的窗口（可能在托盘里）唤到前台
static void BringExistingToFront(HWND exist)
{
    if (!exist || !IsWindow(exist)) return;
    if (!IsWindowVisible(exist)) ShowWindow(exist, SW_SHOW);
    if (IsIconic(exist)) ShowWindow(exist, SW_RESTORE);
    SetWindowPos(exist, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);
    SetForegroundWindow(exist);
}

// 放行低权限进程发来的自定义消息（普通权限的新实例通知管理员权限的旧实例退出用）
static void AllowMessageFromLowerIntegrity(HWND hwnd, UINT msg)
{
    using PFN = BOOL (WINAPI*)(HWND, UINT, DWORD, PVOID);
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    auto fn = u32 ? (PFN)GetProcAddress(u32, "ChangeWindowMessageFilterEx") : nullptr;
    if (fn) {
        struct { DWORD cbSize; DWORD ExtStatus; } f = { sizeof(f), 0 };
        fn(hwnd, msg, 1 /*MSGFLT_ALLOW*/, &f);
    }
}

// 防双开选择弹窗（独立自绘窗口，不依赖主界面的全局状态）
// 返回 1 = 关闭正在运行的程序并启动新进程；0 = 保持正在运行的程序（唤醒其窗口）
static int g_askChoice = 0;

struct AskDlgState {
    int focus = 0;   // 0 = 保持运行并唤醒窗口（默认） 1 = 关闭旧程序并启动新进程
    int hot = -1;
    int down = -1;
    HFONT fTitle = nullptr, fBody = nullptr;
};

static void AskButtonRect(int w, int h, int idx, RECT& r)
{
    const int bw = 208, bh = 38, gap = 12, mx = 24;
    int x = mx + idx * (bw + gap);
    int y = h - bh - 24;
    r = { x, y, x + bw, y + bh };
}

static void AskDlgPaint(HWND hwnd, AskDlgState& st)
{
    PAINTSTRUCT ps;
    HDC hdc = BeginPaint(hwnd, &ps);
    RECT rc; GetClientRect(hwnd, &rc);
    const int w = rc.right, h = rc.bottom;
    HDC mem = CreateCompatibleDC(hdc);
    HBITMAP bmp = CreateCompatibleBitmap(hdc, w, h);
    HBITMAP oldBmp = (HBITMAP)SelectObject(mem, bmp);

    HBRUSH bg = CreateSolidBrush(RGB(247, 249, 253));
    FillRect(mem, &rc, bg);
    DeleteObject(bg);
    SetBkMode(mem, TRANSPARENT);

    HFONT oldFont = (HFONT)SelectObject(mem, st.fTitle);
    SetTextColor(mem, RGB(32, 41, 56));
    RECT rt = { 24, 20, w - 24, 52 };
    DrawTextW(mem, L"已有 GitHub 加速正在运行", -1, &rt, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    SelectObject(mem, st.fBody);
    SetTextColor(mem, RGB(90, 104, 124));
    const wchar_t* lines[] = {
        L"同一时间只能运行一个实例，避免端口监听与 hosts 冲突。",
        L"· 保持运行：唤醒已有窗口，本次启动退出。",
        L"· 启动新进程：先关闭旧程序并停止加速（会还原 hosts），",
        L"  再启动本次进程。",
    };
    int y = 62;
    for (const wchar_t* line : lines) {
        RECT r = { 24, y, w - 24, y + 22 };
        DrawTextW(mem, line, -1, &r, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        y += 26;
    }

    for (int i = 0; i < 2; ++i) {
        RECT br; AskButtonRect(w, h, i, br);
        bool primary = (i == 0);
        bool hover = (st.hot == i);
        bool press = (st.down == i);
        COLORREF fill, border, fg;
        if (primary) {
            fill = press ? RGB(28, 96, 196) : (hover ? RGB(52, 132, 238) : RGB(40, 120, 230));
            border = fill; fg = RGB(255, 255, 255);
        } else {
            fill = press ? RGB(218, 228, 242) : (hover ? RGB(242, 246, 252) : RGB(255, 255, 255));
            border = RGB(206, 216, 232); fg = RGB(32, 41, 56);
        }
        HBRUSH hb = CreateSolidBrush(fill);
        HPEN hp = CreatePen(PS_SOLID, 1, border);
        HBRUSH ob = (HBRUSH)SelectObject(mem, hb);
        HPEN op = (HPEN)SelectObject(mem, hp);
        RoundRect(mem, br.left, br.top, br.right, br.bottom, 12, 12);
        SelectObject(mem, ob); SelectObject(mem, op);
        DeleteObject(hb); DeleteObject(hp);
        if (st.focus == i) {
            // 键盘焦点提示：按钮外圈蓝色描边
            HPEN fp = CreatePen(PS_SOLID, 1, RGB(40, 120, 230));
            HPEN ofp = (HPEN)SelectObject(mem, fp);
            HBRUSH obr = (HBRUSH)SelectObject(mem, GetStockObject(NULL_BRUSH));
            RoundRect(mem, br.left - 4, br.top - 4, br.right + 4, br.bottom + 4, 16, 16);
            SelectObject(mem, obr); SelectObject(mem, ofp);
            DeleteObject(fp);
        }
        SelectObject(mem, st.fBody);
        SetTextColor(mem, fg);
        RECT tr = br;
        DrawTextW(mem, primary ? L"保持运行并唤醒窗口" : L"关闭旧程序并启动新进程", -1, &tr,
                  DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }
    SelectObject(mem, oldFont);

    BitBlt(hdc, 0, 0, w, h, mem, 0, 0, SRCCOPY);
    SelectObject(mem, oldBmp);
    DeleteObject(bmp);
    DeleteDC(mem);
    EndPaint(hwnd, &ps);
}

static LRESULT CALLBACK AskDlgProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    AskDlgState* st = (AskDlgState*)GetWindowLongPtrW(hwnd, GWLP_USERDATA);
    switch (msg)
    {
    case WM_NCCREATE: {
        auto* cs = (CREATESTRUCTW*)lParam;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, (LONG_PTR)cs->lpCreateParams);
        return TRUE;
    }
    case WM_ERASEBKGND:
        return 1;
    case WM_PAINT:
        if (st) AskDlgPaint(hwnd, *st);
        return 0;
    case WM_MOUSEMOVE: {
        if (!st) return 0;
        int x = (short)LOWORD(lParam), y = (short)HIWORD(lParam);
        RECT rc; GetClientRect(hwnd, &rc);
        int hot = -1;
        for (int i = 0; i < 2; ++i) {
            RECT b; AskButtonRect(rc.right, rc.bottom, i, b);
            if (PtInRect(&b, POINT{ x, y })) hot = i;
        }
        if (hot != st->hot) {
            st->hot = hot;
            TRACKMOUSEEVENT tme = { sizeof(tme), TME_LEAVE, hwnd, 0 };
            TrackMouseEvent(&tme);
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }
    case WM_MOUSELEAVE:
        if (st && st->hot != -1) { st->hot = -1; InvalidateRect(hwnd, nullptr, FALSE); }
        return 0;
    case WM_LBUTTONDOWN: {
        if (!st) return 0;
        int x = (short)LOWORD(lParam), y = (short)HIWORD(lParam);
        RECT rc; GetClientRect(hwnd, &rc);
        st->down = -1;
        for (int i = 0; i < 2; ++i) {
            RECT b; AskButtonRect(rc.right, rc.bottom, i, b);
            if (PtInRect(&b, POINT{ x, y })) { st->down = i; st->focus = i; }
        }
        SetFocus(hwnd);
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    }
    case WM_LBUTTONUP: {
        if (!st) return 0;
        int x = (short)LOWORD(lParam), y = (short)HIWORD(lParam);
        RECT rc; GetClientRect(hwnd, &rc);
        int hit = -1;
        for (int i = 0; i < 2; ++i) {
            RECT b; AskButtonRect(rc.right, rc.bottom, i, b);
            if (PtInRect(&b, POINT{ x, y })) hit = i;
        }
        int down = st->down;
        st->down = -1;
        if (hit >= 0 && hit == down) {
            g_askChoice = (hit == 1) ? 1 : 0;
            DestroyWindow(hwnd);
            return 0;
        }
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    }
    case WM_KEYDOWN:
        if (!st) break;
        if (wParam == VK_ESCAPE) { g_askChoice = 0; DestroyWindow(hwnd); return 0; }
        if (wParam == VK_RETURN || wParam == VK_SPACE) {
            g_askChoice = (st->focus == 1) ? 1 : 0;
            DestroyWindow(hwnd);
            return 0;
        }
        if (wParam == VK_TAB || wParam == VK_LEFT || wParam == VK_RIGHT) {
            st->focus = st->focus ? 0 : 1;
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }
        return 0;
    case WM_CLOSE:
        g_askChoice = 0;
        DestroyWindow(hwnd);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

static int AskRunningInstanceAction()
{
    g_askChoice = 0;
    HINSTANCE inst = GetModuleHandleW(nullptr);
    // 图标资源含 16/24/32/48/64/128 各尺寸 PNG，直接按系统标题栏尺寸加载即可保留 alpha 透明
    HICON icoBig = (HICON)LoadImageW(inst, MAKEINTRESOURCEW(IDI_APPICON), IMAGE_ICON,
        GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON), LR_DEFAULTCOLOR);
    HICON icoSmall = (HICON)LoadImageW(inst, MAKEINTRESOURCEW(IDI_APPICON), IMAGE_ICON,
        GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_DEFAULTCOLOR);
    if (!icoBig) icoBig = icoSmall;
    if (!icoSmall) icoSmall = icoBig;
    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = AskDlgProc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hIcon = icoBig;
    wc.hIconSm = icoSmall;
    wc.lpszClassName = L"GitHubAccelAskDlg";
    RegisterClassExW(&wc);

    AskDlgState st;
    st.fTitle = CreateFontW(-21, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"微软雅黑");
    st.fBody = CreateFontW(-14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"微软雅黑");

    DWORD style = WS_POPUP | WS_CAPTION | WS_SYSMENU;
    RECT rc = { 0, 0, 476, 238 };
    AdjustWindowRectEx(&rc, style, FALSE, 0);
    int ww = rc.right - rc.left, wh = rc.bottom - rc.top;
    int sx = (GetSystemMetrics(SM_CXSCREEN) - ww) / 2;
    int sy = (GetSystemMetrics(SM_CYSCREEN) - wh) / 2;
    HWND hwnd = CreateWindowExW(WS_EX_TOPMOST, L"GitHubAccelAskDlg", L"GitHub 加速",
        style | WS_VISIBLE, sx, sy, ww, wh, nullptr, nullptr, inst, &st);
    if (hwnd) {
        SetForegroundWindow(hwnd);
        SetFocus(hwnd);
        MSG msg;
        while (IsWindow(hwnd) && GetMessageW(&msg, nullptr, 0, 0) > 0) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    DeleteObject(st.fTitle);
    DeleteObject(st.fBody);
    UnregisterClassW(wc.lpszClassName, inst);
    if (icoBig) DestroyIcon(icoBig);
    if (icoSmall && icoSmall != icoBig) DestroyIcon(icoSmall);
    return g_askChoice;
}

// 让正在运行的旧实例退出（先请它按标准路径退出并还原 hosts，旧版本不响应时强制结束）
static bool CloseRunningInstance(HWND exist)
{
    DWORD pid = 0;
    GetWindowThreadProcessId(exist, &pid);
    DWORD_PTR unused = 0;
    LRESULT ok = SendMessageTimeoutW(exist, WM_APP_GRACEFUL_EXIT, 0, 0,
        SMTO_ABORTIFHUNG, 8000, &unused);
    if (ok) {
        // 等待旧实例完成 StopAccel（停止监听、还原 hosts）并销毁窗口
        for (int i = 0; i < 100 && IsWindow(exist); ++i) Sleep(50);
    }
    if (!IsWindow(exist)) return true;

    // 旧版本不认识 WM_APP_GRACEFUL_EXIT（或卡死）：强制结束进程
    if (pid) {
        HANDLE hp = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (hp) {
            TerminateProcess(hp, 0);
            WaitForSingleObject(hp, 4000);
            CloseHandle(hp);
            for (int i = 0; i < 60 && IsWindow(exist); ++i) Sleep(50);
        }
    }
    return !IsWindow(exist);
}

// 等单实例互斥对象随旧进程退出而销毁（对象不存在时 OpenMutex 返回 ERROR_FILE_NOT_FOUND）
static bool WaitSingleInstanceFree(int ms)
{
    for (int waited = 0; waited < ms; waited += 50) {
        HANDLE m = OpenMutexW(SYNCHRONIZE, FALSE, L"Local\\GitHubAccel_SingleInstance");
        if (!m) return true;
        CloseHandle(m);
        Sleep(50);
    }
    return false;
}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR lpCmdLine, int nCmdShow)
{
    SetProcessDPIAware();   // 提前：防双开弹窗与主窗口使用同一套像素与字体尺寸

    // 单实例保护：禁止双开导致 443 监听、hosts 写入与托盘图标互相冲突。
    // 已有实例运行时弹窗让用户选择：保持正在运行的程序（唤醒窗口），
    // 或关闭旧程序后启动当前这个新进程。
    // 自带 --start 的提权重启（旧实例正在退出）与 --replace 的提权接管不弹窗，直接接管。
    HANDLE hSingle = CreateMutexW(nullptr, TRUE, L"Local\\GitHubAccel_SingleInstance");
    bool relaunchStart = (wcsstr(lpCmdLine, L"--start") != nullptr);
    bool replaceMode = (wcsstr(lpCmdLine, L"--replace") != nullptr);
    if (hSingle && GetLastError() == ERROR_ALREADY_EXISTS && !relaunchStart) {
        HWND exist = nullptr;
        for (int i = 0; i < 30 && !exist; ++i) {
            exist = FindWindowW(L"GitHubAccelClass", nullptr);
            if (!exist) Sleep(50);   // 首实例可能刚在初始化窗口
        }
        if (!exist && !replaceMode) {
            // 旧实例可能正在启动或退出，静默退出保持原行为
            CloseHandle(hSingle);
            return 0;
        }
        if (exist) {
            int choice = replaceMode ? 1 : AskRunningInstanceAction();
            if (choice == 0) {
                BringExistingToFront(exist);   // 保持正在运行的程序：唤醒其窗口
                CloseHandle(hSingle);
                return 0;
            }
        }
        // 选择的“关闭旧程序并启动新进程”：先让旧实例退出，再重新抢单实例锁
        CloseHandle(hSingle);
        hSingle = nullptr;
        bool closed = !exist || CloseRunningInstance(exist);
        if (closed) closed = WaitSingleInstanceFree(4000);
        if (closed) {
            hSingle = CreateMutexW(nullptr, TRUE, L"Local\\GitHubAccel_SingleInstance");
            if (hSingle && GetLastError() == ERROR_ALREADY_EXISTS) {
                CloseHandle(hSingle);
                hSingle = nullptr;
            }
        }
        if (!hSingle) {
            // 关不掉旧实例多为权限不足（旧实例是管理员）：提权重启自己带 --replace 再试一次
            if (!replaceMode && !IsAdmin()) {
                wchar_t exe[MAX_PATH] = {};
                GetModuleFileNameW(nullptr, exe, MAX_PATH);
                HINSTANCE r = ShellExecuteW(nullptr, L"runas", exe, L"--replace", nullptr, SW_SHOWNORMAL);
                if ((INT_PTR)r > 32) return 0;
            }
            MessageBoxW(nullptr,
                L"未能关闭正在运行的程序。\n\n请从托盘（或任务栏）的“GitHub 加速”图标右键选择“退出”，然后再重新打开本程序。",
                L"GitHub 加速", MB_OK | MB_ICONWARNING);
            if (exist) BringExistingToFront(exist);
            return 0;
        }
        // 已接管单实例锁：继续正常启动流程
    }

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 1;

    WNDCLASSEXW lc = {};
    lc.cbSize = sizeof(lc); lc.lpfnWndProc = RuleListProc;
    lc.hInstance = hInstance; lc.lpszClassName = L"GitHubAccelRuleList";
    lc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    RegisterClassExW(&lc);

    WNDCLASSEXW dc = {};
    dc.cbSize = sizeof(dc); dc.lpfnWndProc = DiagListProc;
    dc.hInstance = hInstance; dc.lpszClassName = L"GitHubAccelDiagList";
    dc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    RegisterClassExW(&dc);

    WNDCLASSEXW fc = {};
    fc.cbSize = sizeof(fc); fc.lpfnWndProc = FlowListProc;
    fc.hInstance = hInstance; fc.lpszClassName = L"GitHubAccelFlowList";
    fc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    RegisterClassExW(&fc);

    HICON hBigIcon = (HICON)LoadImageW(hInstance, MAKEINTRESOURCEW(IDI_APPICON),
        IMAGE_ICON, 32, 32, LR_DEFAULTCOLOR);
    if (!hBigIcon) hBigIcon = (HICON)LoadIconW(hInstance, MAKEINTRESOURCEW(IDI_APPICON));
    g_hAppIcon = hBigIcon;
    HICON hSmallIcon = (HICON)LoadImageW(hInstance, MAKEINTRESOURCEW(IDI_APPICON),
        IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR);

    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(wc); wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance; wc.lpszClassName = L"GitHubAccelClass";
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hIcon = hBigIcon; wc.hIconSm = hSmallIcon;
    RegisterClassExW(&wc);

    DWORD style = WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN;   // 可调整大小，WM_GETMINMAXINFO 限制最小 760x630，布局随尺寸重排
    RECT rc = { 0, 0, DESIGN_W, DESIGN_H };
    AdjustWindowRectEx(&rc, style, FALSE, WS_EX_CONTROLPARENT);

    HWND hwnd = CreateWindowExW(WS_EX_CONTROLPARENT, L"GitHubAccelClass",
        L"GitHub 加速 · hosts + SNI 反代", style,
        CW_USEDEFAULT, CW_USEDEFAULT, rc.right - rc.left, rc.bottom - rc.top,
        nullptr, nullptr, hInstance, nullptr);
    if (!hwnd) { WSACleanup(); return 1; }
    g_hMainHwnd = hwnd;
    // 允许普通权限启动的第二个实例发来自定义退出消息（否则管理员实例会被 UIPI 拦截）
    AllowMessageFromLowerIntegrity(hwnd, WM_APP_GRACEFUL_EXIT);

    ShowWindow(hwnd, nCmdShow);
    SetTab(g_tab);   // 主窗口显示后再校正子控件可见性，避免 WS_EX_COMPOSITED 下初始误显
    UpdateWindow(hwnd);

    // 自提权重启带 --start 参数，启动后自动开始加速
    if (wcsstr(lpCmdLine, L"--start"))
        StartAccel(hwnd);

    MSG msg = {};
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        if (!IsDialogMessageW(hwnd, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    DestroyIcon(hBigIcon);
    DestroyIcon(hSmallIcon);
    if (g_nid.hIcon && g_nid.hIcon != g_hAppIcon) DestroyIcon(g_nid.hIcon);
    if (hSingle) CloseHandle(hSingle);
    return (int)msg.wParam;
}
