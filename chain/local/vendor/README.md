长安链证书生成工具
------------------

`cryptogen-2.3.4-source.tar.gz` 保存长安链 cryptogen v2.3.4 的上游源码，提交为 `9fc287780205101d0a17f1b79a40023312ec81be`。归档通过 `git archive --format=tar.gz --prefix=chainmaker-cryptogen/ <提交>` 生成，许可见 [LICENSE](cryptogen-LICENSE.txt) 和 [NOTICE](cryptogen-NOTICE.txt)。 [上游仓库](https://git.chainmaker.org.cn/chainmaker/chainmaker-cryptogen)

源码部署时，`../build-tools.sh` 使用归档内的 Go 模块编译证书工具。工程包中的 Linux amd64 工具以同一版本构建，用于为每次新部署生成新的本机证书。
