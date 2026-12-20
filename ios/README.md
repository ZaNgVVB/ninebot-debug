# NinebotDebug iOS (MZ1 30 修复与诊断版)

基于 `EVWD1337/NinebotDebug` 协议层逐字节移植的原生 **iOS（SwiftUI + CoreBluetooth）** 应用，针对 **九号 MZ1 30（`47DB` / `RAW F43VCU` / 内嵌 `nanoboot`）** 实车刷写 0% 超时问题实现完整修复与诊断工具链。

## 核心改动与功能

1. **车型识别补全 (`47DB`)**：
   - `VehicleModelCatalog` 新增 `47DB -> Mz1 30`（及 `N9DF -> F90M`），默认扫描直接可见并自动切换 `MZ1 30` 方案；同时保留无过滤扫描。
2. **MZ1 30 `nanoboot` 握手重试与 `0x3E` / `0x23` 路由自适应**：
   - 发送第 1 次 `IAP_BEGIN` 触发 DIS 主程序写 `"UpDa"` 并硬复位进 `nanoboot` 后，保持蓝牙连接并按重试计划补发 `IAP_BEGIN`（覆盖 `nanoboot` 10 秒引导窗口）；
   - 同时兼容接收 `dst=0x3E` 与 `dst=0x23` 应答帧；自动模式下先探测 `src=0x3E`，若无应答再自动切换 `src=0x23`，命中后锁定可用路由供后续 `IAP_WRITE` / `IAP_CRC` / `IAP_RESET` 使用；
   - 自动处理 `nanoboot` 返回 `status=5`（状态机已复位至 `iap_state=1`）后的即时补发确认。
3. **强制锁定 `128 B` 分包**：
   - 为 `MZ1 30`（及 `F90M`）禁用 `224 B` 高速分包，强制按 `128 B` 发送；尾包按真实长度发送不越界零填充，匹配 `nanoboot` `iap_trans` 校验规则。
4. **安全「仅测握手不写 Flash」探测 + 全量 BLE 解密帧日志**：
   - 独立提供「仅测握手不写 Flash」按钮，只触发进入 `nanoboot` 并判定情况 A / 情况 B 路由，绝不发送 `IAP_WRITE`、不擦写 Flash（等待约 10 秒仪表自动安全退出升级界面）；
   - 解密并记录全部 TX / RX / 非请求帧（含 `01 -> 23 cmd=03 reg=0x52` 升级界面通知），支持过滤、复制与一键分享 `.txt` 抓包日志。
5. **固件完整性校验与双重确认**：
   - 内置 `MZ1_30_DIS_v2_0_4_stock.bin` 与 `MZ1_30_DIS_v2_0_4_speed_kw.bin`（复用仓库 `app/src/main/assets/`），刷写前自动核验 SHA-256、Ninebot TEA 密文校验和、`RAW F43VCU` 平台头及内部 CRC32，并执行两次独立确认。

## 构建与安装未签名 IPA

- GitHub Actions 工作流：[`.github/workflows/ios-ipa.yml`](../.github/workflows/ios-ipa.yml)
- 每次推送至 `main` 或手动触发 `workflow_dispatch` 后，CI 会自动：
  1. 使用 `xcodegen` 生成 Xcode 工程；
  2. 在 iOS 模拟器上运行 `NinebotProtocolTests`（验证与上游 Java 一致的 Encryption2 / TEA 黄金测试向量、固件校验和及 MZ1 30 握手/分包逻辑）；
  3. 编译 `Release` / `iphoneos` (`arm64`) 并打包为未签名 `NinebotDebugIOS-MZ130-unsigned.ipa` 上传至 Actions Artifacts。
- 下载 Artifact 后可通过 **TrollStore**、**SideStore**、**AltStore**、**Sideloadly** 或自签工具签名安装到 iPhone（iOS 15.0+）。
