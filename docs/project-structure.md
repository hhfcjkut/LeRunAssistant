# 项目结构

## 基本信息

| 项 | 值 |
| --- | --- |
| 包名 | `com.lerun.mock` |
| 应用名 | 乐跑助手 |
| 版本 | V20（versionName `v20` / versionCode `500`） |
| 语言/平台 | Java / Android |
| DEX 数量 | 1 |

## 客户端结构（仅低危部分）

```text
com.lerun.mock
├── 页面层
│   ├── StartActivity            启动页
│   ├── MainActivity             首页
│   ├── DisclaimerActivity       免责声明/环境确认
│   ├── InfoActivity             信息说明
│   ├── ToolsActivity            工具页
│   ├── ClockActivity            打卡/时间页
│   ├── AutoClockActivity        自动打卡页
│   ├── DrawActivity             路线绘制页
│   ├── H5LoginActivity          H5 登录页
│   ├── nr.NrActivity            跑步主页面
│   ├── nr.ManifestoActivity     说明页
│   ├── nr.DiagActivity          诊断页
│   ├── nr.AccountInfoActivity   账号信息
│   ├── nr.WxLoginActivity / WxQrLoginActivity / WxNativeLoginActivity  微信登录
│   └── wxapi.WXEntryActivity    微信回调
├── 地图与路线
│   ├── AutoTiles                地图瓦片预取
│   ├── DrawPage                 地图页面入口
│   ├── Geo                      坐标换算与距离计算
│   ├── RoadKit                  路网吸附入口
│   ├── RoadSnap                 路网吸附实现
│   ├── RouteSimplify            路线抽稀/平滑
│   ├── RouteStore               路线保存/读取
│   └── TileFetch                地图瓦片读取与缓存
├── 界面组件与辅助
│   ├── nr.TimeChartView         折线图组件
│   └── nr.TargetDistance        目标距离读取与同步
└── 第三方组件
    ├── ZXing                    二维码
    └── 微信 OpenSDK
```

服务端协议、签名、密钥与凭证、内核/注入、风控/检测、人脸验证、上传提交等高危内容不在公开范围。
