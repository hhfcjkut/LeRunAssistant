#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
步道乐跑项目 · 系统链索引生成器

产出（都在 04-参数索引/）：
  参数索引.csv      人工整理的参数/取值/证据 总表
  文档索引.csv      01-文档 全量文件清单（标题/行数/大小/链归属）
  接口-链归属.csv   390 接口表 × 03-数据链 中实际出现的接口

只读文件 + 写这三个 CSV，不改任何原始文档。
用法：python3 build_index.py
"""
import csv
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]          # 步道乐跑项目
CHAIN_DIR = ROOT / "07-系统链" / "03-数据链"
OUT = ROOT / "07-系统链" / "04-参数索引"
DOC_DIR = ROOT / "01-文档"

# 公开副本排除的服务器研究/管理端文档关键词
SERVER_SENSITIVE = re.compile(r"服务器|服务端|后台|越权|渗透|管理员|密钥|凭证|资产|教师|测试点|打卡点管理|H5鉴权|SchoolAdmin|ThinkPHP|深挖|明文|角色校验")

# ---------------------------------------------------------------- 参数总表
# (参数, 层, 出现位置, 取值/含义, 所属链, 证据[项目根相对路径 + :行])
P = [
    # —— 协议公共 ——
    ("access_token", "协议", "Login/RefreshToken", "刷新令牌接口只认 access_token（不是 token）", "C11", "01-文档/步道乐跑-客户端凭证获取与登录方案.txt:176"),
    ("sign", "签名", "所有 App 接口", "普通/X7/W7 三套规则，按接口查表", "C13", "01-文档/步道乐跑-全链路定论-20261214.md:157"),
    ("lpXX", "签名", "X7 接口", "名=lp+mobileModel[1:2]+timestamp[3:4]；值=Base64(AES-CBC(C9[ts%15], umid+md5(ts)))", "C13", "01-文档/步道乐跑-密钥总表-20261213.md:88"),
    ("lp46(stopRun)", "签名", "Run/stopRunV278", "唯一例外：值直接填 getTimestampV278 返回的 str（32hex 会话票据）", "C13,C01", "01-文档/步道乐跑-全链路定论-20261214.md:175"),
    ("key", "协议", "V7 接口 body", "key=<base64(AES-128-CBC(json))>；体密钥按接口分 6 类", "C13", "01-文档/步道乐跑-全链路定论-20261214.md:181"),
    ("data", "协议", "小程序 body", "ostype=5 时 body=data=<urlencode(base64(AES-CBC(json)))>", "C13", "01-文档/步道乐跑-分支系统与检测规则逻辑-20261214.md:49"),
    ("ostype", "协议", "公共参数", "App=1；小程序=5（两套 body 形态不同）", "C01,C10", "01-文档/步道乐跑-分支系统与检测规则逻辑-20261214.md:49"),
    ("version", "协议", "公共参数", "App=233（4.3.3）；小程序=1", "C01", "01-文档/步道乐跑-分支系统与检测规则逻辑-20261214.md:49"),
    ("timestamp", "协议", "公共参数", "秒级时间戳；参与签名、lpXX 取模、防重放", "C13", "01-文档/步道乐跑-送点打通与提交通关全攻略-20261214.md:62") if False else ("timestamp", "协议", "公共参数", "秒级时间戳；参与签名、lpXX 取模、防重放", "C13", "01-文档/步道乐跑-全链路定论-20261214.md:142"),
    ("nonce", "协议", "公共参数", "请求随机串", "C01", "01-文档/步道乐跑-全链路定论-20261214.md:140"),
    ("umid", "协议", "公共参数 / lpXX", "非空即可，服务端只取 lpXX 里的 md5(ts) 做防重放", "C13", "01-文档/步道乐跑-打点打通与提交通关全攻略-20261214.md:108"),
    ("mobileDeviceId", "协议", "公共参数", "设备标识；X7 签名跳过它；它同时是设备绑定关系（一账号一台）", "C03,C13", "01-文档/步道乐跑-系统树总图-20261214.md:84"),
    ("school_id", "协议", "公共参数", "学校 id；服务端只认 token 绑定值，传参改不了", "C01", "01-文档/步道乐跑-全链路定论-20261214.md:390"),
    ("term_id", "协议", "公共参数", "学期 id；791 账号为 13066", "C01,C07", "01-文档/步道乐跑-全链路定论-20261214.md:390"),

    # —— 签名 / 密钥 ——
    ("SALT_OLD", "签名", "普通签名", "[已脱敏]，尾拼：md5(Σkv + SALT_OLD)", "C13", "01-文档/步道乐跑-密钥总表-20261213.md:37"),
    ("SALT_NEW", "签名", "X7 签名", "[已脱敏]，头拼：md5(SALT_NEW + Σkv)，跳过 mobileDeviceId", "C13", "01-文档/步道乐跑-密钥总表-20261213.md:38"),
    ("K_NEW_GAME / IV", "密钥", "默认体加密", "[已脱敏] / [已脱敏]", "C13", "01-文档/步道乐跑-密钥总表-20261213.md:46"),
    ("K_PARAMS_NEW_GAME / IV", "密钥", "X7 体加密", "[已脱敏] / [已脱敏]", "C13", "01-文档/步道乐跑-密钥总表-20261213.md:48"),
    ("K_SHUMENG / IV", "密钥", "数美相关", "[已脱敏] / [已脱敏]", "C13", "01-文档/步道乐跑-密钥总表-20261213.md:50"),
    ("K_ZFB / IV", "密钥", "支付宝相关", "[已脱敏] / [已脱敏]", "C13", "01-文档/步道乐跑-密钥总表-20261213.md:52"),
    ("K_CABINET / IV", "密钥", "柜子相关", "[已脱敏] / [已脱敏]", "C13", "01-文档/步道乐跑-密钥总表-20261213.md:54"),
    ("K_QR_CODE / IV", "密钥", "个人码", "[已脱敏] / [已脱敏]；qrcode_info 明文=uid|school|学号|姓名|…", "C13", "01-文档/步道乐跑-密钥总表-20261213.md:56"),
    ("C9", "密钥", "X7 lpXX", "15 对 AES key/iv，按 timestamp % 15 取", "C13", "01-文档/步道乐跑-密钥总表-20261213.md:65"),
    ("X7 名单", "签名", "8 个接口", "quickLoginV339 / RefreshToken / beforeRunV260 / stopRunV278 / gyroscope / setRunLocationRecord / getOssSign / report/getOssSts", "C13", "01-文档/步道乐跑-全链路定论-20261214.md:153"),
    ("V7 名单", "签名", "21 个接口", "登录类、UserAccount/*、Student/Submit*、stopRunV278、beforeRunV260、getOssSign、getOssSts、system/feedback 等 → body 密文 key=", "C13", "01-文档/步道乐跑-全链路定论-20261214.md:181"),
    ("W7", "签名", "1 个接口", "quickLoginV339：普通签名但跳过 nick_name / avatar_url", "C13", "01-文档/步道乐跑-核心参数速查表.txt:29"),
    ("体密钥选择", "签名", "加密分支", "q∈{1,4}→K_NEW_GAME；否则 isX7→K_PARAMS_NEW_GAME；默认 K_NEW_GAME", "C13", "01-文档/步道乐跑-全链路定论-20261214.md:185"),
    ("getTimestampV278", "签名", "取票据接口", "不在 X7 表；体密钥 K_NEW_GAME；返回 timestamp + str(32hex)", "C13,C01", "01-文档/步道乐跑-脱壳与密钥全表.txt:494"),

    # —— 时间闸门 ——
    ("time_rule_arr.start_time", "时间", "beforeRunV260", "21600（06:00）", "C02", "01-文档/步道乐跑-全链路定论-20261214.md:64"),
    ("time_rule_arr.end_time", "时间", "beforeRunV260", "79200（22:00）", "C02", "01-文档/步道乐跑-全链路定论-20261214.md:65"),
    ("time_rule_arr.min_distance", "时间", "beforeRunV260", "1.50 km", "C02", "01-文档/步道乐跑-跑步规则总表-20261214.md:63"),
    ("time_rule_arr.max_distance", "时间", "beforeRunV260", "5.00 km（超出只计 5）", "C02", "01-文档/步道乐跑-跑步规则总表-20261214.md:64"),
    ("time_rule_arr.min_pace / max_pace", "时间", "beforeRunV260", "540 / 180 秒/km → 3'00\"~9'00\"", "C02", "01-文档/步道乐跑-跑步规则总表-20261214.md:78"),
    ("time_rule_arr.min_num", "时间", "beforeRunV260", "2（每日有效次数，按 start 所在北京日）", "C02", "01-文档/步道乐跑-跑步规则总表-20261214.md:47"),
    ("term_num", "时间", "beforeRunV260", "40（学期目标次数）", "C02", "01-文档/步道乐跑-跑步规则总表-20261214.md:50"),
    ("run_start_time / run_end_time", "时间", "beforeRun 顶层", "18000 / 82800（05:00~23:00）＝允许进跑步页，不是有效时段", "C02", "01-文档/步道乐跑-跑步规则总表-20261214.md:32"),
    ("time_type", "判定", "记录回读", "3=有效时段；1=无效（84 条 -1 全对应 1，16 条 1 全对应 3）", "C02", "01-文档/步道乐跑-100条记录铁证-time_type决定生死-20261214.md:10"),
    ("new_time_type", "判定", "本地库 / 提交", "定向跑必须=3；=1 → status=5", "C02", "01-文档/步道乐跑-参数数值含义对照-20261214.md:34"),
    ("record_status", "判定", "记录回读", "1 有效 / 5 无效(次数等) / 14 超时段 / 23 时间异常 / 33 打卡点异常 / 59 人脸不合格", "C01,C02,C04", "01-文档/步道乐跑-打点打通与提交通关全攻略-20261214.md:530"),
    ("error_type", "判定", "记录回读", "59=人脸不合格（与 record_status 同时出现）", "C04", "01-文档/步道乐跑-客户端凭证获取与登录方案.txt:221"),
    ("record_failed_reason", "判定", "记录回读", "失败原因文案；status=0 时看它", "C01", "01-文档/步道乐跑-分支系统与检测规则逻辑-20261214.md:263"),
    ("判定顺序", "判定", "服务端", "时段 → 时间异常(|提交−end_time|) → 次数 → 日期 → 去重", "C02", "01-文档/步道乐跑-全链路定论-20261214.md:104"),
    ("时间容差", "判定", "服务端", "|提交时刻−end_time| ≤300s 安全；>5.7h 报时间异常；未来 17s 不判、6h 判开始时间异常", "C02", "01-文档/步道乐跑-全链路定论-20261214.md:107"),
    ("上传时效", "判定", "学校规则", "791=当天内上传；默认文案「三天内」", "C02", "01-文档/步道乐跑-跑步规则总表-20261214.md:175"),

    # —— 跑步协议 ——
    ("latitude / longitude", "协议", "Run/setRunLocationRecord", "明文 form 扁平字段（不是 run_location 数组）", "C01", "01-文档/步道乐跑-全链路定论-20261214.md:143"),
    ("game_id", "协议", "打点 / 提交", "跑区 id；791=1745；type=1 时生效、!=0", "C01,C09", "01-文档/步道乐跑-全链路定论-20261214.md:143"),
    ("point_ids", "协议", "打点 / 提交", "本趟已命中的点 id；多报一个 → 33 打卡点异常", "C09", "01-文档/步道乐跑-打点打通与提交通关全攻略-20261214.md:476"),
    ("run_location", "协议", "错误写法", "数组 → 恒 status=0 参数错误（客户端内存结构，不是线上字段）", "C01", "01-文档/步道乐跑-全链路定论-20261214.md:147"),
    ("record_str", "协议", "stopRunV278", "md5(轨迹明文)；同一值只能交一次（去重）", "C01", "01-文档/步道乐跑-全链路定论-20261214.md:215"),
    ("step_info", "协议", "stopRunV278", "{\"interval\":60,\"list\":[per]*(used_time/60)}；必须填满", "C01", "01-文档/步道乐跑-全链路定论-20261214.md:213"),
    ("step_num", "协议", "stopRunV278", "distance*1000/0.5；模拟定位时为 0；记录铁证表明 0 仍可有效", "C01,C12", "01-文档/步道乐跑-全链路定论-20261214.md:214"),
    ("shake_num", "协议", "stopRunV278", "加速度摇动计数；模拟定位时 0", "C12", "01-文档/步道乐跑-客户端反作弊实证-20261214.md:128"),
    ("record_file", "协议", "stopRunV278", "OSS 轨迹文件 key", "C01", "01-文档/步道乐跑-打点打通与提交通关全攻略-20261214.md:186"),
    ("record_img / file_img", "协议", "stopRunV278", "现场照片字段；续跑必须保留（否则抓拍学校判不合格）", "C15", "01-文档/步道乐跑-刷脸点冻结与续跑机制.txt:119"),
    ("log_data", "协议", "stopRunV278", "打点明细 JSON；格式 [{latitude,longitude,longtitude,point_id,time,distance}]（拼写 longtitude）", "C01", "01-文档/参考项目-cqut-lepao-PROTOCOL.md:145"),
    ("run_check_res", "协议", "stopRunV278", "本号无风控时填 '[]'", "C01", "01-文档/步道乐跑-全链路定论-20261214.md:212"),
    ("run_face_verify_id", "协议", "stopRunV278", "常量占位 1231231231231（无脸学校）；有脸时来自 faceVerify", "C04", "01-文档/步道乐跑-全链路定论-20261214.md:208"),
    ("session_id", "协议", "stopRunV278", "本地 DB 全 NULL → 传空串", "C01", "01-文档/步道乐跑-全链路定论-20261214.md:209"),
    ("is_running_area_valid", "协议", "stopRunV278", "0（不是 1）", "C01", "01-文档/步道乐跑-全链路定论-20261214.md:210"),
    ("pass_total / pass_effective_num", "协议", "stopRunV278", "0 / 0（不是点数）", "C01", "01-文档/步道乐跑-全链路定论-20261214.md:211"),
    ("action_type/sessionid/nc_token/sig/scene", "协议", "stopRunV278", "OssSlideEntity 无痕验证；is_check_* 全 0 时留空", "C01", "01-文档/步道乐跑-全链路定论-20261214.md:207"),
    ("is_check_* 风控开关", "判定", "beforeRunV260", "deepkonw/geetest/device/shumeng/geedevice/face=0；is_check_time=1（791）", "C12", "01-文档/步道乐跑-全链路定论-20261214.md:221"),
    ("start_time / end_time / used_time", "协议", "stopRunV278", "end_time 用服务器秒；start=end−used_time；used_time=轨迹时长", "C02,C15", "01-文档/步道乐跑-全链路定论-20261214.md:113"),

    # —— 点位 / 打卡 ——
    ("point_id", "点位", "GetZonePoints / point_list", "点位 id；791 有 21777/21778/21779", "C09", "01-文档/步道乐跑-点位四分类与字段全参数-20261214.md:237"),
    ("jingwei", "点位", "GetZonePoints / beforeRun", "字符串「纬度,经度」，14 位小数", "C09", "01-文档/步道乐跑-点位四分类与字段全参数-20261214.md:102"),
    ("type(静态)", "点位", "Run/GetZonePoints", "1=普通点（13586）；3=方位点（1131）；2 从不出现", "C09", "01-文档/步道乐跑-点位四分类与字段全参数-20261214.md:205"),
    ("type(beforeRun)", "点位", "run_line_info.point_list[]", "恒 \"2\" = 本趟分配标记，不是点的种类", "C09", "01-文档/步道乐跑-点位四分类与字段全参数-20261214.md:122"),
    ("point_type", "点位", "beforeRun", "1=普通定位；2=跟随/特殊；≥3=特殊。vena≠0 优先判跟随，不冻结", "C09", "01-文档/乐跑助手-跟随随机点B方案报告-20261214.md:54"),
    ("vena_point_id", "点位", "beforeRun", "非 0 = 跟随点；>0 先于 point_type>=2 判定", "C09", "01-文档/乐跑助手-跟随随机点B方案报告-20261214.md:55"),
    ("point_type_str", "点位", "Run/getTermDetail", "服务端下发中文打卡模式；791 全 100 条=自由打卡", "C09", "01-文档/步道乐跑-100条记录铁证-time_type决定生死-20261214.md:53"),
    ("is_del / ctrl_status / is_online", "点位", "beforeRun point_list", "1/0 废点判据：任一不满足则废", "C09", "01-文档/步道乐跑-点位四分类与字段全参数-20261214.md:137"),
    ("exp / index", "点位", "beforeRun point_list", "exp 不是过期时间；index 全 0=顺序无关", "C09", "01-文档/步道乐跑-点位四分类与字段全参数-20261214.md:123"),
    ("status(静态)", "点位", "Run/GetZonePoints", "1=可用，2/3=停用；全平台 1/2/3 = 13605/885/227", "C09", "01-文档/步道乐跑-点位四分类与字段全参数-20261214.md:211"),
    ("GetZonePoints 字段", "点位", "Run/GetZonePoints", "仅 8 列：point_id/jingwei/name/cover_url/detail/type/status/exact_address", "C09", "01-文档/步道乐跑-点位四分类与字段全参数-20261214.md:36"),
    ("beforeRun point_list 字段", "点位", "beforeRun", "13 列：id/game_id/type/index/address/is_del/jingwei/exp/ctrl_status/vena_point_id/cover_url/is_online/point_type", "C09", "01-文档/步道乐跑-点位四分类与字段全参数-20261214.md:121"),
    ("pass_num / pass_rate / repeat_num", "点位", "beforeRun 顶层", "791：0 / 0 / 0", "C09", "01-文档/步道乐跑-点位四分类与字段全参数-20261214.md:161"),
    ("real_point_type / set_point_type", "点位", "beforeRun 顶层", "学校设置/实际生效的点位方式", "C09", "01-文档/步道乐跑-点位四分类与字段全参数-20261214.md:155"),
    ("is_limit_range / is_capture_zone", "点位", "beforeRun 顶层", "791：0 / 0；is_limit_range=0 → 不校验跑区多边形", "C09", "01-文档/步道乐跑-跑步规则总表-20261214.md:110"),
    ("random_distance / refresh_point_count", "点位", "beforeRun", "300 米刷新 / 3 次（某定向学校样本）", "C09", "01-文档/步道乐跑-服务端参数组全量.txt:24"),
    ("120m 命中半径", "判定", "打点判定", "打点坐标 vs 点坐标 ≤120m 判命中；报多判 33", "C09", "01-文档/乐跑助手-跟随随机点B方案报告-20261214.md:63"),
    ("全量点位", "数据", "GetAllZone→GetZonePoints", "1867 跑区 / 14717 点 / 1809 区有点 / 1002 学校", "C09", "01-文档/步道乐跑-点位四分类与字段全参数-20261214.md:196"),
    ("type=3 不进本趟", "判定", "beforeRun", "1745 的 21779 静态 type=3 status=1 也不下发；只下发 21777/21778", "C09", "01-文档/步道乐跑-点位四分类与字段全参数-20261214.md:245"),

    # —— 人脸 ——
    ("face_verify_type", "人脸", "beforeRun", "0 关闭 / 1 App 内底图比对 / 2 支付宝", "C04", "01-文档/步道乐跑-人脸验证资料全集.txt:80"),
    ("run_face_verify_config", "人脸", "beforeRun", "start_status / middle_status / stop_status + middle_distance（791 曾配 300m）", "C04", "01-文档/步道乐跑-人脸验证实测档案.txt:64"),
    ("middle_distance", "人脸", "run_face_verify_config", "跑到 N 米触发中段人脸", "C04", "01-文档/步道乐跑-人脸验证实测档案.txt:69"),
    ("is_register_face", "人脸", "beforeRun", "1=学校已有底图，不重复注册", "C04", "01-文档/步道乐跑-跑步规则总表-20261214.md:134"),
    ("face_file", "人脸", "Run2/faceVerify", "Base64(照片)；普通签名接口", "C04", "01-文档/步道乐跑-人脸验证资料全集.txt:23"),
    ("zfb_face_verify_num", "人脸", "记录回读", "合格记录=1，不合格=0", "C04", "01-文档/步道乐跑-人脸验证实测档案.txt:250"),
    ("addSchFaceInfo", "人脸", "Run2/addSchFaceInfo", "multipart 注册底图；假图恒 100；只有真脸可过", "C04", "01-文档/步道乐跑-人脸验证实测档案.txt:151"),
    ("updateZfbStatus", "人脸", "Run2/updateZfbStatus", "回「更新成功」但服务端不认（假解）", "C04", "01-文档/步道乐跑-人脸验证实测档案.txt:172"),

    # —— 设备 ——
    ("activity_bind_device", "设备", "界面/绑定链", "一个账号只能绑定一个设备；未绑定设备跑的记录不关联成绩", "C03", "01-文档/步道乐跑-系统树总图-20261214.md:62"),
    ("checkUserDeviceV278 / getDeviceCheckInfo", "设备", "Run2/*", "未打通（status=100 缺参数）；打通可查服务端认不认设备", "C03", "01-文档/步道乐跑-系统树总图-20261214.md:93"),
    ("蓝牙扫描", "设备", "activity_bind_device", "扫周边蓝牙识别「同一台手机」，不是连手环", "C03", "01-文档/步道乐跑-系统树总图-20261214.md:88"),

    # —— 登录 / 凭证 ——
    ("三条 token 路", "登录", "客户端", "①root 读 MMKV/leveldb ②剪贴板粘贴 ③H5 登录（需账号密码）", "C11", "01-文档/步道乐跑-客户端凭证获取与登录方案.txt:317"),
    ("CertificatePinner ×4", "登录", "官方 App", "targetSdk=33 + 无 networkSecurityConfig + 4 处证书固定 → 抓包死", "C11", "01-文档/步道乐跑-客户端凭证获取与登录方案.txt:18"),
    ("refresh_token", "登录", "Login/RefreshToken", "有效期 30 天", "C11", "01-文档/步道乐跑-客户端凭证获取与登录方案.txt:178"),
    ("status 102", "登录", "登录/刷新", "单活动会话被顶（该账号已在其他手机登录）", "C11", "01-文档/步道乐跑-客户端凭证获取与登录方案.txt:193"),
    ("status 101", "判定", "所有接口", "登录信息失效（签名过了的指纹）", "C11", "01-文档/步道乐跑-核心参数速查表.txt:165"),
    ("password (checkPwd)", "登录", "UserAccount/checkPwd", "参数名 password；uid 改了就 101", "C11", "01-文档/步道乐跑-交接总览-2026-12-12.md:127"),
    ("H5 验证码 URL", "登录", "index.php?s=index/Login/verify&token=X", "必须用 & 不能 ?；verify 与 newLogin 同一 token", "C11", "01-文档/步道乐跑-客户端凭证获取与登录方案.txt:113"),
    ("refresh 失败状态 102", "登录", "RefreshToken", "同账号其他手机登录 → 102", "C11", "01-文档/步道乐跑-客户端凭证获取与登录方案.txt:193"),

    # —— 恢复跑步 / 本地库 ——
    ("IS_HAVE_DRDATA", "恢复", "USER_LOCAL_INFO", "0=不恢复，1=恢复；每次冷启动清 0", "C06", "01-文档/步道乐跑-全链路定论-20261214.md:276"),
    ("START_TIME", "恢复", "USER_LOCAL_INFO", "必须精确等于 LOCAL_DIRECTION_RUN_RECORD._id（=start_time）", "C06", "01-文档/步道乐跑-全链路定论-20261214.md:292"),
    ("恢复查询", "恢复", "LOCAL_DIRECTION_RUN_RECORD", "WHERE START_TIME=<g0> AND IS_UPLOAD=0 LIMIT 1", "C06", "01-文档/步道乐跑-全链路定论-20261214.md:287"),
    ("RECORD_STR / PATH", "恢复", "LOCAL_DIRECTION_RUN_RECORD", "记录轨迹 md5 / .direction_run/*.txt 路径", "C06", "01-文档/步道乐跑-恢复跑步完全控制手册-20261214.md:519"),
    ("chcon 上下文", "恢复", "轨迹文件", "u:object_r:app_data_file:s0:c97,c257,c512,c768；cp 会丢 categories", "C06", "01-文档/步道乐跑-全链路定论-20261214.md:307"),
    ("LOCATION_RESULT", "本地库", "数据库表", "发送位置/搜索位置用，不是跑步轨迹表", "C06", "01-文档/步道乐跑-全链路定论-20261214.md:354"),
    ("bdtm_db_encrypt", "本地库", "databases", "SQLCipher；密码 [已脱敏]；compat 3", "C06", "01-文档/步道乐跑-全链路定论-20261214.md:331"),
    ("真 root", "本地库", "系统", "/debug_ramdisk/su（which su 找不到）", "C06", "01-文档/步道乐跑-全链路定论-20261214.md:322"),

    # —— 冻结续跑 / 助手 ——
    ("v2 三不变量", "助手", "冻结续跑", "轨迹只生成一次；会话时钟；used_time ≡ 轨迹时长", "C15", "01-文档/步道乐跑-冻结与续跑v2重做定死-20261214.md:102"),
    ("暂停文件", "助手", "/data/data/com.lerun.mock/files", "run_pause.json（v2；无时长上限）", "C15", "01-文档/步道乐跑-冻结与续跑v2重做定死-20261214.md:243"),
    ("pauseDistM", "助手", "冻结半径", "用户可选，默认 10 米；末点不冻（2026-12-14 改定）", "C15", "01-文档/步道乐跑-冻结与续跑v2重做定死-20261214.md:190"),
    ("venaAsFace", "助手", "lerun_noroot 键", "0=vena 点按跟随点（不冻）；1=按实体刷脸点处理", "C15", "01-文档/乐跑助手-跟随随机点B方案报告-20261214.md:186"),
    ("VenaPool", "助手", "助手存储", "键 school_id:run_zone_id；上限 40 点；merge/load/clear", "C15", "01-文档/乐跑助手-跟随随机点B方案报告-20261214.md:71"),
    ("routeSource==1", "助手", "随机跑模式", "打卡点只作锚点，log_data / point_ids 不上报", "C15", "01-文档/乐跑助手-跟随随机点B方案报告-20261214.md:171"),
    ("最新交付", "助手", "02-APK交付", "V11.7 APK：md5 0c757d63aa878bb4591711f9596721c6，54.2MB（版本 11.7.0/324 见同文档:3）", "C15", "01-文档/乐跑助手-V11.7-全量诊断抓取-20261215.md:4"),

    # —— 反作弊 ——
    ("isFromMockProvider", "反作弊", "客户端", "真 dex 0 调用；客户端不检测模拟位置", "C12", "01-文档/步道乐跑-客户端反作弊实证-20261214.md:11"),
    ("CheatMonitoringRule", "反作弊", "服务端下发", "服务端下发规则，客户端比对后回传 is_cheat；791 为空不判", "C12", "01-文档/步道乐跑-客户端反作弊实证-20261214.md:79"),
    ("android_cheats", "反作弊", "beforeRun", "客户端只展示，不执行", "C12", "01-文档/步道乐跑-客户端反作弊实证-20261214.md:112"),
    ("android_gps_* 阈值", "反作弊", "beforeRun", "max_distance=30 / start_precision=30 / log_precision=100 / process_precision=100", "C12", "01-文档/步道乐跑-分支系统与检测规则逻辑-20261214.md:209"),
    ("step_num=0 铁证", "反作弊", "记录回读", "16 条有效里 2 条 step_num=0 → 步数不是有效判据", "C12", "01-文档/步道乐跑-100条记录铁证-time_type决定生死-20261214.md:36"),

    # —— H5 / 体测 / 签到 ——
    ("getScoreV330", "H5", "bdlp_h5_fitness_test", "uid+token+school_id；返回 report_id + 成绩项", "C07", "01-文档/步道乐跑-体测H5专题与21个接口-20261214.md:47"),
    ("report_id", "H5", "fitness/getScoreV330", "203316(2024) / 203317(2026)", "C07", "01-文档/步道乐跑-体测H5专题与21个接口-20261214.md:65"),
    ("save_score 14 字段", "H5", "fitness/save_score", "8 成绩项 + 6 眼睛字段 + report_id；恒「未初始化」判死", "C07", "01-文档/步道乐跑-体测H5专题与21个接口-20261214.md:96"),
    ("签到四种方式", "签到", "bdlp_api_signin", "定位 / 定点 / 口令码 / 二维码", "C08", "01-文档/步道乐跑-分支系统与检测规则逻辑-20261214.md:70"),
    ("STUDENT_LOG_SIGN_REGION", "签到", "本地表", "14 字段：SITE_ID/SIGN_ID/SIGNIN_RANGE/SIGNIN_LATITUDE/SIGNIN_LONGITUDE/SIGNIN_TIME/…", "C08", "01-文档/步道乐跑-分支系统与检测规则逻辑-20261214.md:71"),
    ("Signin_latitude", "签到", "bdlp_api_signin 参数", "表字段全大写，接口参数首字母大写", "C08", "01-文档/步道乐跑-分支系统与检测规则逻辑-20261214.md:76"),

    # —— OSS / 轨迹 ——
    ("OSS bucket", "OSS", "轨迹上传", "bucket lptiyu-data；endpoint oss-cn-hangzhou", "C01", "01-文档/步道乐跑-全链路定论-20261214.md:255"),
    ("OSS key 路径", "OSS", "轨迹上传", "Public/Upload/file/run_record/<YYYYMMDD>/412/<md5>.txt", "C01", "01-文档/步道乐跑-全链路定论-20261214.md:256"),
    ("OSS 签名", "OSS", "直传", "V1 签名；canon 必须含 Content-MD5，漏了 403", "C01", "01-文档/步道乐跑-全链路定论-20261214.md:251"),
    ("STS", "OSS", "report/getOssSts", "每小时过期；重新取即可", "C01", "01-文档/步道乐跑-全链路定论-20261214.md:255"),
    ("轨迹字段", "OSS", "轨迹 .txt 明文", "[{o:经度,a:纬度,s:瞬时速度,l:1}]；base64(AES-CBC(K_NEW_GAME))", "C01", "01-文档/步道乐跑-全链路定论-20261214.md:237"),

    # —— 测试点管理 ——
]

# 去掉重复参数名（保留第一个）
seen = set()
params = []
for row in P:
    if row[0] in seen:
        continue
    seen.add(row[0])
    params.append(row)


def write_params():
    OUT.mkdir(parents=True, exist_ok=True)
    path = OUT / "参数索引.csv"
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["参数/字段", "层", "出现位置", "取值/含义", "所属链", "证据(项目根相对:行)"])
        for row in params:
            w.writerow(row)
    return len(params)


CHAIN_RULES = [
    ("C01", ["全链路", "打点", "轨迹", "记录铁证", "记录格式"]),
    ("C02", ["时间", "100条记录", "规则总表", "参数数值含义"]),
    ("C03", ["设备"]),
    ("C04", ["人脸", "刷脸", "zfb"]),
    ("C06", ["恢复跑步"]),
    ("C07", ["体测", "成绩"]),
    ("C08", ["签到"]),
    ("C09", ["点位", "打卡", "type", "point"]),
    ("C10", ["六个", "系统树"]),
    ("C11", ["登录", "凭证", "token", "密钥"]),
    ("C12", ["反作弊", "作弊", "检测", "风控"]),
    ("C13", ["密钥", "脱壳", "加密", "XOR", "签名", "KwProtect"]),
    ("C15", ["助手", "冻结", "版本", "交付", "更新说明"]),
]


def guess_chain(name):
    hits = []
    low = name.lower()
    for cid, words in CHAIN_RULES:
        for w in words:
            if w.lower() in name or w.lower() in low:
                hits.append(cid)
                break
    return ",".join(hits) if hits else ""


def write_docs_index():
    rows = []
    files = sorted(DOC_DIR.glob("*"))
    for p in files:
        if not p.is_file():
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except Exception:
            text = ""
        lines = text.splitlines()
        title = ""
        for ln in lines:
            s = ln.strip()
            if not s:
                continue
            if s.startswith("#"):
                title = s.lstrip("#").strip()
            else:
                title = s
            break
        if SERVER_SENSITIVE.search(p.name + " " + title):
            continue
        rows.append([p.name, len(lines), p.stat().st_size, title[:120], guess_chain(p.name)])
    path = OUT / "文档索引.csv"
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["文件", "行数", "字节", "标题/首行", "链归属(按文件名关键词自动)"])
        w.writerows(rows)
    return len(rows)


TEXT_EXTS = {".md", ".txt", ".py", ".sh", ".json", ".jsonl", ".csv", ".log", ".html", ".js", ".smali", ".sql", ".xml", ".yml", ".yaml", ".java", ".kt", ".c", ".h"}


def first_line_of(p):
    try:
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            for ln in f:
                t = ln.strip()
                if t:
                    return t.lstrip("#").strip()[:120]
    except Exception:
        pass
    return ""


def write_project_file_index():
    rows = []
    for p in sorted(ROOT.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(ROOT).as_posix()
        parts = rel.split("/")
        top = parts[0] + ("/" if len(parts) > 1 else "")
        ext = p.suffix.lower()
        title = first_line_of(p) if ext in TEXT_EXTS and p.stat().st_size < 2_000_000 else ""
        if not rel.startswith("07-系统链/") and SERVER_SENSITIVE.search(rel + " " + title):
            continue
        rows.append([rel, top, p.stat().st_size, ext or "-", guess_chain(rel), title])
    path = OUT / "全项目文件索引.csv"
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["相对路径", "顶层目录", "字节", "类型", "链归属(关键词自动)", "标题/首行"])
        w.writerows(rows)

    # 目录统计（只按顶层目录汇总）
    agg = {}
    for rel, top, size, ext, chain, title in rows:
        a = agg.setdefault(top, [0, 0])
        a[0] += 1
        a[1] += size
    path2 = OUT / "目录统计.csv"
    with open(path2, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["顶层目录", "文件数", "总字节"])
        for top in sorted(agg):
            w.writerow([top, agg[top][0], agg[top][1]])
    return len(rows), len(agg)


TABLE_CHAINS = {
    "ARTICLE_ENTITY": ("未归类", ""),
    "BASE_ENTITY": ("C10", "01-文档/步道乐跑-分支系统与检测规则逻辑-20261214.md:128"),
    "CUSTOM_INFO": ("C10,C07", "01-文档/步道乐跑-分支系统与检测规则逻辑-20261214.md:132"),
    "DISCOVER_MODEL": ("未归类", ""),
    "GAME_RECORD_ENTITY": ("C01,C10", ""),
    "GRADE_INFO": ("C07", ""),
    "HOME_SORT": ("未归类", ""),
    "LOCAL_DIRECTION_RUN_RECORD": ("C01,C06,C15", "01-文档/步道乐跑-全链路定论-20261214.md:353"),
    "LOCATION_RESULT": ("C06", "01-文档/步道乐跑-全链路定论-20261214.md:354"),
    "QUESTION_MODEL": ("C10", "01-文档/步道乐跑-分支系统与检测规则逻辑-20261214.md:64"),
    "RUN_RECORD_ENTITY": ("C01,C07,C09", "01-文档/步道乐跑-点位四分类与字段全参数-20261214.md:405"),
    "SCHOOL_AD_RESPONSE": ("未归类", ""),
    "SCHOOL_MESSAGE_INFO": ("未归类", ""),
    "SCHOOL_MORE_INFO": ("未归类", ""),
    "SEARCH_HISTORY": ("未归类", ""),
    "SENSOR_INFO": ("C01,C15", ""),
    "SPORTS_TASK_STUDENT": ("C07,C10", ""),
    "STATUS_BEFORE_RUN_INFO": ("C01,C09", "01-文档/步道乐跑-点位四分类与字段全参数-20261214.md:404"),
    "STUDENT_IDENTIFY_INFO": ("C11", ""),
    "STUDENT_LOG_SIGN_REGION": ("C08", "01-文档/步道乐跑-分支系统与检测规则逻辑-20261214.md:71"),
    "TOPIC_ENTITY": ("未归类", ""),
    "UPLOAD_GRADE_TASK": ("C07", ""),
    "USER_DETAILS": ("C09,C11", ""),
    "USER_LOCAL_INFO": ("C06,C11,C15", "01-文档/步道乐跑-全链路定论-20261214.md:352"),
    "VIDEO_CACHE": ("C10", ""),
    "WATCH_HISTORY_DATA": ("C10", "01-文档/步道乐跑-分支系统与检测规则逻辑-20261214.md:131"),
    "run_points": ("C09", "01-文档/步道乐跑-点位四分类与字段全参数-20261214.md:403"),
}


def write_table_chain_index():
    rows = []
    for t in sorted(TABLE_CHAINS):
        chains, ev = TABLE_CHAINS[t]
        rows.append([t, chains, ev, f"07-系统链/01-客户端/官方App/数据库-29表/{t}.md"])
    path = OUT / "数据表-链归属.csv"
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["表名", "所属链", "证据(项目根相对:行)", "表结构文件"])
        w.writerows(rows)
    return len(rows)


def load_interface_table():
    """扫描当前公开的接口文档，得到 Controller/method 清单。"""
    base = ROOT / "07-系统链" / "02-服务端" / "api2.lptiyu.com" / "v3-api.php"
    names = set()
    for p in base.rglob("*.md"):
        stem = p.stem
        if "__" not in stem:
            continue
        ctrl = p.parent.name
        method = stem.split("__", 1)[1]
        names.add(ctrl + "/" + method)
    return names


def write_api_chain_index():
    known = load_interface_table()
    chain_hits = {}
    for p in sorted(CHAIN_DIR.glob("*.md")):
        cid = p.name.split("-")[0]
        text = p.read_text(encoding="utf-8", errors="replace")
        for m in re.finditer(r"\b([A-Z][A-Za-z0-9_]*)/([A-Za-z_][A-Za-z0-9_]*)", text):
            uri = m.group(1) + "/" + m.group(2)
            if uri in known:
                chain_hits.setdefault(uri, set()).add(cid)
    rows = []
    for uri in sorted(chain_hits):
        rows.append([uri, ",".join(sorted(chain_hits[uri]))])
    path = OUT / "接口-链归属.csv"
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["接口", "命中链"])
        w.writerows(rows)

    # 覆盖清单：公开的接口清单，标出是否被链文档引用
    full = []
    for uri in sorted(known):
        ctrl = uri.split("/")[0] if "/" in uri else ""
        chains = ",".join(sorted(chain_hits.get(uri, [])))
        full.append([uri, ctrl, chains if chains else "未纳入链"])
    path2 = OUT / "接口-覆盖清单.csv"
    with open(path2, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["接口", "控制器", "链归属(链文档已引用则填C号，否则未纳入链)"])
        w.writerows(full)
    return len(rows), len(known)


if __name__ == "__main__":
    n_params = write_params()
    n_docs = write_docs_index()
    n_api, n_known = write_api_chain_index()
    n_files, n_tops = write_project_file_index()
    n_tables = write_table_chain_index()
    print(f"参数索引.csv       : {n_params} 行")
    print(f"文档索引.csv       : {n_docs} 行")
    print(f"接口-链归属.csv    : {n_api} 个接口被链文档引用（接口全表 {n_known} 个）")
    print(f"全项目文件索引.csv : {n_files} 个文件 / {n_tops} 个顶层目录")
    print(f"数据表-链归属.csv  : {n_tables} 张表")
