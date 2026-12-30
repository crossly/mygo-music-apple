# mygo-music-apple

纯 JavaScript 实现的 **Apple Music** 插件，面向 [Molly Music（茉莉音乐 · HarmonyOS NEXT）](https://github.com/crossly/molly-music) 与 [MyGo Music](https://github.com/egoist/mygo-music)。**零外部二进制进程依赖**，完整运行在插件沙盒中。

## 核心特性

- **零外部进程，纯 JS 实现**：无需 `amhelper`、无需桌面桥接服务，直接通过 Molly Music 移动端插件兼容性校验。
- **一键网页登录**：复用内置 `host.webSignIn`（ArkWeb）打开 `music.apple.com` 登录并自动提取 `media-user-token`（同时保留设置页手动填入 Token 兜底）。
- **全量曲库与资料库**：支持首页个性化推荐、排行榜、最近添加、全库搜索（歌曲/专辑/歌手/歌单）、专辑/歌手/歌单详情、红心收藏同步、自建歌单增删改及电台。
- **逐字卡拉 OK 歌词**：解析 Apple Music 官方 TTML 逐字时间轴歌词与翻译，并提供 `lrclib.net` 自动兜底。
- **256 kbps AAC 完整播放**：内置纯 JS Widevine L3 CDM（优先调用宿主 `@kit.CryptoArchitectureKit` 加速，自动回退纯 JS `BigInt` CRT RSA）+ ISO BMFF fMP4 CENC（`AES-128-CTR`）原地解密重封装，经宿主通用 `host.mediaCache` 持久化为标准 `.m4a` 交给 `AVPlayer` 硬解播放，支持缓存秒开与未登录 30 秒试听开关。

## 测试

```bash
npm test
```
