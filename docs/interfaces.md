# 通用接口

以下为客户端内部通用接口的签名抽象，不包含服务端协议、地址、签名或凭证。

## 坐标与几何 `Geo`

```java
static double distance(double lat1, double lng1, double lat2, double lng2);
static double bearing(double lat1, double lng1, double lat2, double lng2);
static double length(List<double[]> points);
static List<double[]> densify(double lat1, double lng1, double lat2, double lng2);
static double[] wgs2gcj(double lat, double lng);
static double[] gcj2wgs(double lat, double lng);
```

## 路网吸附

```java
// RoadKit
static void init(Context ctx);
static boolean ready();
static List<double[]> snapAnchors(List<double[]> anchors);

// RoadSnap
static Grid build(Context ctx, double lat, double lng, double radius);
static List<double[]> snap(Grid grid, List<double[]> points, int[] flags);
static List<double[]> planCircle(Grid grid, double[] anchor, double radius);
static List<double[]> planLoop(Grid grid, double[] a, double[] b, boolean[] flags);
static List<double[]> planTwo(Grid grid, double[] a, double[] b);
```

## 地图瓦片

```java
// AutoTiles
static int pickZoom(double lat, double lng);
static int prefetch(Context ctx, double lat, double lng, double radius);

// TileFetch
static byte[] get(String url);
static void prefetch(...);
static void clear();
static int size();
```

## 路线存储 `RouteStore`

```java
static List<String> list();
static List<double[]> load(String name);
static void save(String name, List<double[]> points);
static void remove(String name);
static String selected();
static void setSelected(String name);
```

## 图表 `TimeChartView`

```java
void push(float value);
void clear();
```
