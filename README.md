# JustTrustMePro

一个 Xposed/LSPosed 模块，在 Android 14+ 上绕过 Java/Android 框架层的 TLS 证书校验与证书固定（SSL Pinning），让 HTTP(S) 流量可以被 mitmproxy、Charles、Burp 等调试代理解密抓包。

## 兼容性

- Android 14+（`minSdk = 34`，`targetSdk = 34`），已在 Android 15（SDK 35）真机验证
- Xposed API 82（LSPosed、EdXposed 或兼容框架）
- 对本模块覆盖的 Java/Common TLS 栈，无需在设备安装 CA 证书

## 可以做什么

### 标准 TLS 栈

- `SSLContext.init` TrustManager 替换（JSSE）
- `HttpsURLConnection` 的 HostnameVerifier 与 `SSLSocketFactory` 读写
- `TrustManagerFactory.getTrustManagers` 及其返回的 `X509TrustManager` 实例
- Conscrypt：`TrustManagerImpl` 各类信任校验重载、`checkTrustedRecursive` 兜底、`X509TrustManagerExtensions`、`Platform.checkServerTrusted/checkClientTrusted`、`Conscrypt.wrapHostnameVerifier`、`com.android.org.conscrypt.OkHostnameVerifier`
- Android NetworkSecurityConfig：`NetworkSecurityTrustManager` 信任校验与 `checkPins`

### OkHttp

- OkHttp 2/3/4/5 `CertificatePinner`（`check`、`check$okhttp`、`findMatchingPins`）
- `OkHostnameVerifier`（v2/v3 两个包名）
- `OkHttpClient$Builder.hostnameVerifier`、单参/双参 `sslSocketFactory`，以及 OkHttp 2 的 `setHostnameVerifier` / `setSslSocketFactory`
- 混淆/重定位 OkHttp：TLS 建连时从调用栈沿字段类型图主动发现 `CertificatePinner`（按 JVM 签名形态识别，不依赖类名/字段名/方法名），命中后直接放行 `check` 与 `findMatchingPins`，不等第一次请求失败

### WebView 与 X5

- 框架 WebView 与腾讯 X5 的 `WebViewClient.onReceivedSslError`，通过构造函数和 `setWebViewClient` 动态覆盖混淆/自定义子类
- `SslErrorHandler.cancel()` 重定向为 `proceed()`，并兼容其他 proceed 类方法名
- 默认开启 WebView 远程调试（`chrome://inspect` 可见）

### 第三方库

- TrustKit（`PinningTrustManager`、`OkHostnameVerifier`）
- Appcelerator / Fabric / Netty / Appmattus Certificate Transparency 的 Pinning TrustManager
- Cordova SSL 证书检查插件
- IBM Worklight HostnameVerifier
- `xutils`、`ch.boye.httpclientandroidlib`、以及 App 自带 Apache `AbstractVerifier` 的主机名校验

### Cronet 与动态兜底

- Cronet Java Builder：强制 `enablePublicKeyPinningBypassForLocalTrustAnchors(true)`、跳过 `addPublicKeyPins`
- 动态兜底：App 代码直接抛出 `SSLPeerUnverifiedException` 时，自动 hook 该直接调用方返回 void/boolean 的校验方法

### 类加载适配

- 按 LSPosed 作用域逐包安装 hook；延迟目标类在 `Application.attach` 后按 0.5s、1.5s、4s、10s、20s 重试，适配 multi-dex 和晚加载库

## 不能做什么

- **原生 TLS 栈**：NDK 中的 BoringSSL/OpenSSL、Flutter（`ssl_verify_peer_cert`）、React Native、原生 TrustKit、Cronet 原生/QUIC 校验；Cronet Builder hook 只移除 Java 层配置的 pin
- **自定义握手后校验**：App 从 `SSLSession.getPeerCertificates()` 取证书自行比对 SPKI/哈希并抛出自定义异常（非 `SSLPeerUnverifiedException`），无法通用绕过
- **常规校验静态覆盖不到的自定义 pinner**：App 自写的非 OkHttp 校验逻辑、被 R8 完全内联的 pinner 无法预先按形态定位；动态兜底只在第一次异常后生效，且只 hook 直接调用方里返回 void/boolean 的方法，此类场景首次请求仍可能失败
- **App 环境对抗**：不绕过 root/VPN/代理/Frida/调试检测，不处理无视系统代理或走 QUIC/HTTP3 的流量
- **系统进程**：有意跳过 `android` 包（`system_server`）
- **无运行时 UI/开关**：作用域内 App 的所有 hook 常开，没有单 hook 开关或应用内日志查看器；WebView 远程调试无条件开启

## 安装使用

### 环境要求

- 已 root 的 Android 14+ 设备
- LSPosed（或其他 Xposed API 82 实现）

### 步骤

1. 安装 APK
2. 在 LSPosed 管理器启用 **JustTrustMePro**
3. 在模块作用域勾选目标 App
4. 强行停止并重新启动目标 App
5. 让设备或 App 走你的 HTTP(S) 代理，然后查看解密后的流量

日志 tag 为 `JustTrustMePro`：

```sh
adb logcat -s JustTrustMePro:*
```

## 构建

```sh
git clone https://github.com/NewSpongeBob/JustTrustMePro.git
cd JustTrustMePro
./gradlew testDebugUnitTest assembleDebug
```

APK 输出路径：`app/build/outputs/apk/debug/`

## 已验证场景

- 设备：Samsung SM-S9210，Android 15（SDK 35），user 0
- 目标：配置了作用域的第三方 App（不具名）
- 结果：JSSE、Conscrypt、NetworkSecurityTrustManager、OkHttp、WebView、Cronet Builder 与第三方校验 hook 均安装成功；未在设备安装 CA 的情况下，本地 MITM 代理成功解密了该 App 的多路 HTTPS 请求（46 条 `CONNECT` 隧道）；其被 R8 混淆的 OkHttp `CertificatePinner` 也已通过签名形态主动识别并放行

## 后续路线

1. **更强的混淆/内联识别**：已通过 TLS 握手调用栈的字段类型图主动发现混淆 `CertificatePinner`；后续可加 dex 静态扫描，覆盖被 R8 完全内联的情况
2. **补全第三方覆盖**：Certificate Transparency 拦截器、企业 SDK 的 pinning 封装，以及更多 Cordova/WebView 桥接检查
3. **配置与可观测性**：单 hook 开关、可关闭默认 WebView 调试、更完整的 hook 日志、可选设置界面
4. **Android 16/17 验证**：覆盖 Android 14–17 的真机回归矩阵，跟进方法签名变化（如 Android 17 的 `TrustManagerImpl.getTrustedChainForServer`），评估双入口支持 libxposed API 102
5. **原生层配套（独立方向）**：用 Frida/Zygisk/native hook 覆盖 BoringSSL、Flutter、Cronet 原生/QUIC，这部分不属于本 Java 模块能力范围
6. **自动化测试**：构建专用测试 APK，并用 CI instrumentation 覆盖各 Android 版本的 hook 注册与 TLS 绕过

## 参考项目与致谢

基础框架与早期参考：

- [Xposed Framework](https://github.com/rovo89/Xposed)
- [JustTrustMePP](https://github.com/JunGe-Y/JustTrustMePP)

本项目的 hook 覆盖与能力边界对照了以下 6+1 个项目：

1. [Fuzion24/JustTrustMe](https://github.com/Fuzion24/JustTrustMe) — 经典 Xposed JustTrustMe 基线
2. [sensepost/objection](https://github.com/sensepost/objection) — Frida 通用 unpinning（TrustManagerImpl `verifyChain`/`checkTrustedRecursive`、OkHttp 等）
3. [hang666/JustTrustMePro](https://github.com/hang666/JustTrustMePro) — 同源上游，Android 14+ 重构基础
4. [kirklin/TrustMe](https://github.com/kirklin/TrustMe) — 较新的 LSPosed 方案（PinManager、Cronet、OkHttp 重定位扫描等）
5. [pccr10001/SSLUnpinner](https://github.com/pccr10001/SSLUnpinner) — libxposed API 102/legacy 双入口、动态 `SSLPeerUnverifiedException` 兜底与长尾第三方目标
6. [0xdad0/ssl-kill-switch-lsposed](https://github.com/0xdad0/ssl-kill-switch-lsposed) — `SslErrorHandler.cancel → proceed`、OkHttp Builder 清理、Zygote/native 方向
7. [CreditTone/hooker](https://github.com/CreditTone/hooker) — Frida 版 JustTrustMe（含 BoringSSL unpinning 与逆向脚本工具链）

本项目仅用于已授权的安全测试、逆向研究与调试，请只用于你拥有或获得测试许可的应用。
