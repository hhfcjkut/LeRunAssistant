# 数据模型

## `Geo`（坐标与几何）

- 坐标转换：`wgs2gcj`、`gcj2wgs`、`outOfChina`、`transformLat`、`transformLng`
- 距离/方位：`distance`、`bearing`、`length`、`densify`
- 常量：`PI`、`AXIS`、`EE`

## `RouteStore`（路线存储）

保存于本地，用于管理多条路线：

| 字段 | 说明 |
| --- | --- |
| `PREF` | SharedPreferences 名称 |
| `KEY_SEL` | 当前选中路线键 |

主要方法：`list`、`load`、`save`、`remove`、`selected`、`selectedName`、`setSelected`、`safeName`、`dir`、`readAll`。

## `RouteSimplify`（路线抽稀）

| 常量 | 说明 |
| --- | --- |
| `DP_TOL_M` | 抽稀容差 |
| `MIN_GAP_M` | 最小点间距 |
| `MIN_TURN_DEG` | 最小转角阈值 |
| `CHAIKIN_ROUNDS` | Chaikin 平滑轮数 |
| `MIN_INPUT` | 最少输入点数 |

方法：`simplify`、`dp`、`chaikin`、`distSq`、`recurse`。

## `TimeChartView`（图表）

字段：`values`、`count`、`capacity`、`title`、`chartTitle`、`emptyText`、`signed`、`maxFixed`、`xUnit`。

方法：`push`、`clear`、`onDraw`。

## `TargetDistance`（目标距离）

方法：`hav`（球面距离）、`selectedLength`（读取当前目标距离）、`sync`（同步到界面）。
