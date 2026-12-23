# 界面分工

| 页面 | 职责 |
| --- | --- |
| `StartActivity` | 启动入口与模式选择 |
| `MainActivity` | 首页 |
| `DisclaimerActivity` | 免责声明、环境确认与权限引导 |
| `InfoActivity` | 信息说明页 |
| `ToolsActivity` | 工具页 |
| `ClockActivity` | 打卡/时间页 |
| `AutoClockActivity` | 自动打卡时间设置 |
| `DrawActivity` | 地图上绘制、保存路线 |
| `H5LoginActivity` | H5 登录页 |
| `nr.NrActivity` | 跑步主页面 |
| `nr.ManifestoActivity` | 说明页 |
| `nr.DiagActivity` | 诊断报告页 |
| `nr.AccountInfoActivity` | 账号信息展示 |
| `nr.WxLoginActivity` | 微信登录 |
| `nr.WxQrLoginActivity` | 微信扫码登录 |
| `nr.WxNativeLoginActivity` | 微信原生登录 |
| `wxapi.WXEntryActivity` | 微信回调入口 |
| `LinkCatcherActivity` | 链接捕获入口 |

## 组件

- `AutoTiles`：按缩放级别自动预取地图瓦片。
- `TileFetch`：瓦片下载、本地缓存与读取。
- `RoadKit` / `RoadSnap`：路网吸附与路径规划。
- `RouteSimplify`：路线抽稀与平滑。
- `RouteStore`：路线本地保存、选择与读取。
- `TimeChartView`：折线图绘制组件。
- `Geo`：坐标换算与距离/方位角计算。
