# 共用邮箱域的承办方 SAML 联邦接入

为赛事承办实体办理联邦发现与 SAML 接入的本地身份来源和校验证据。 资料、人名、联络字段和所有服务均为本地合成。

## 联调使用

使用 Node.js 22。依赖以 package-lock.json 为准，可运行 `npm ci`。 执行 `npm test` 核对合成资料、联调端和实际提供的协议样本。

执行 `npm run partner` 启动协作方资料端，监听本机 3200 端口。启动时可用 PORT 改端口。`GET /` 列出资料表，`GET /data/:table` 返回指定表的原始行与演练时钟约定。同样的资料保存在 `data/exchange.json`，供不运行 HTTP 时直接读取。每张表的 id 只在该来源内识别记录。

执行 `npm run sample` 取得一份本地协议样本。样本生成器仅模拟独立协作端。

## 资料约定

entities 给出承办方编号。discoveryDomains 指定域管理方，delegations 委托一项属于该域的承办实体发现权，entityPermissions 则由中心登记，代表授权方管理指定承办实体的权利。选择入口的线索用 entryHint 中经承办方分发的本地参赛报名标识。样例域均用 .invalid。
generated-saml.mjs 生成 SAML 2.0 受限配置的 XML 响应和合成 IdP 公钥证书。只处理 AuthnRequest 对应的响应，不支持未请求的响应、加密断言或任意 XML 扩展。验真的响应使用对完整 Response 的签名，受众、目的地址、请求标识、Issuer、有效区间和对应 NameID 在标准字段；SP 与 ACS 以 sites 的配置为准。接入候选与正式连接分别登记，metadatas 中 entityId 需要和证书关联。同一 entityId 在不同承办配置下的来源不能靠邮箱识别。
memberships 记录承办方各主体对活动及动作的授权，subject 是批准连接中对应的 NameID。domainChanges 和 trustChanges 分别描述发现停用及身份连接撤信，不相互代替。
domainProofs 是中心通过独立的域控制核验所取得的登记。connectionReviews 给出接入候选公钥校对来源、回环请求与核验期限，留有完成回环的真实 XML 交互。
