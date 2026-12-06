# 来源与第三方组件

NodeScope 是衍生与组合项目，不是从零独立编写的检测引擎。

- [tombcato/clash-ip-checker](https://github.com/tombcato/clash-ip-checker)：原 Python Web、CLI、核心和页面实现来自此 GPL-3.0 项目。原许可证逐字保留于 [LICENSES/GPL-3.0.txt](LICENSES/GPL-3.0.txt)，原作者与贡献者权利保留。为避免传播私有记录，从源码快照开始公开，不复制本地 Git 历史。
- [RegionRestrictionCheck](https://github.com/lmc999/RegionRestrictionCheck)：已有 `core/unlock.py` 端点与判定适配来源，AGPL-3.0。
- [IPQuality](https://github.com/xykt/IPQuality)：已有探针思路及多源参考，AGPL-3.0。本次报告独立实现。
- [ipregion](https://github.com/vernette/ipregion)：多源地区表达的设计参考，MIT，未引入代码。

组合分发采用 AGPL-3.0，GPL-3.0 原部分继续遵循原许可。参见 GPL-3.0 第 13 节与根目录 [LICENSE](LICENSE)。新的 NodeScope 改动 Copyright (c) 2026 NodeScope contributors。

## 本地前端资源

固定版本分发文件保持原样。完整 MIT 许可保存在各自目录，来源与 SHA-256 在 [static/vendor/manifest.json](static/vendor/manifest.json)。

| 组件 | 版本 | 来源 |
| --- | --- | --- |
| Pico CSS | 2.1.1 | https://github.com/picocss/pico |
| Alpine.js | 3.14.9 | https://github.com/alpinejs/alpine |
| CodeMirror | 5.65.16 | https://github.com/codemirror/codemirror5 |

## 免装独立发行包与捆绑运行时组件（`NodeScope-Windows-x64.zip`）

源码仓库工作区默认通过 `requirements*.txt` 安装 Python 依赖，不将第三方依赖源码复制到本仓库。

通过 GitHub Actions（[.github/workflows/release.yml](.github/workflows/release.yml)）构建分发的 Windows 免装独立压缩包 `NodeScope-Windows-x64.zip` 额外捆绑以下第三方二进制与运行时组件，各自保留上游许可证：

- **[MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo)**（包内 `mihomo.exe`）：遵循 **GPL-3.0** 许可证，完整许可证文本随包附带于 [LICENSES/GPL-3.0.txt](LICENSES/GPL-3.0.txt)。免装包在构建阶段直接拉取官方未修改的 Windows x64 发行版二进制；每次构建实际捆绑的精确版本标签（`<tag>`）、资产文件名、SHA-256 摘要以及对应的上游源码树地址（`https://github.com/MetaCubeX/mihomo/tree/<tag>`）均记录在免装包根目录的 `BUILD_MANIFEST.txt` 中。
- **CPython 3.12 运行时与标准库**：遵循 Python Software Foundation License Version 2（PSF-2.0），上游来源 <https://github.com/python/cpython>。
- **OpenSSL 加密库**：随 Python Windows 官方发行版捆绑分发，遵循 Apache License 2.0，上游来源 <https://github.com/openssl/openssl>。
- **`curl_cffi` 与 `curl-impersonate`（`libcurl-impersonate`）**：用于浏览器 TLS 指纹兼容探测，分别遵循 MIT 许可证、curl 许可证及 BoringSSL（ISC / OpenSSL / BSD）相关许可，上游来源 <https://github.com/lexiforest/curl_cffi> 与 <https://github.com/lexiforest/curl-impersonate>。
- **`certifi` 根证书包与 `tzdata` IANA 时区数据包**：分别遵循 MPL-2.0（<https://github.com/certifi/python-certifi>）与 Apache-2.0 / Public Domain（<https://github.com/python/tzdata>），其余通过 PyInstaller 打包的 Python 第三方轮子见 [requirements.txt](requirements.txt) 与 [requirements-cli.txt](requirements-cli.txt)。
