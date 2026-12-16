
部署方式：
推荐cfpage部署。
fork本项目，然后通过导入git项目部署，按照默认设置。最后可以绑定自定义域名
要使用此反向代理访问其他网站，请按照以下步骤操作：

发出请求：只需向您的 Cloudflare Workers URL 发出请求，将请求发送到目标网站。

示例请求：https://your-worker-url.com/https://example.com/

将 your-worker-url.com 替换为您的 Cloudflare Workers URL，example.com 替换为您要代理的目标网站的地址。

处理重定向

反向代理脚本能够处理重定向并适当修改资源路径，以确保正确性。

允许跨域请求

反向代理添加了 CORS（跨源资源共享）头部，以允许跨域请求。这意味着您可以在前端 JavaScript 代码中从不同域（不同域名）发起请求，而不会受到浏览器的跨域安全限制。

用户友好界面

如果您未提供目标网站的 URL，此反向代理还提供了一个用户友好的界面。用户可以在此界面中输入目标网站的 URL，然后点击 "进入代理" 按钮，以便快速代理访问目标网站。


在 Cloudflare 面板上分两步完成：创建 KV 命名空间 → 把它绑定到 Worker。

第一步：创建 KV 命名空间
登录 Cloudflare 控制台。
左侧菜单进入 Storage & Databases（存储和数据库） → KV（旧版叫 Workers KV）。
点击 Create a namespace / 创建命名空间。
名称填一个好记的，例如：proxy-blacklist。
创建后进入该命名空间。
第二步：在 KV 中写入黑名单
进入刚创建的 KV 命名空间。
点击 Add entry / 添加条目。
填写：
Key：blacklist（必须完全一致，大小写敏感）
Value：每行一个域名，例如：
example.com
*.blocked-domain.com
ads.example.net
也可以存 JSON 数组：

["example.com","*.blocked-domain.com"]
点击 Save / 保存。
之后要增加或删除黑名单域名时，直接回来编辑这个 key 的 Value 即可，不需要改代码或重新部署。由于 Worker 有 60 秒缓存，修改后最多约 1 分钟生效。

第三步：绑定到 Worker
左侧进入 Workers & Pages（Workers 和 Pages）。
点击你的代理 Worker，进入详情页。
打开 Settings（设置） 标签页。
找到 Bindings（绑定） → 点击 Add（添加）。
类型选择 KV namespace。
填写：
Variable name（变量名）：BLACKLIST_KV
按当前代码推荐使用 BLACKLIST_KV；如果填 KV 也能被回退逻辑识别。
KV namespace：选择刚才创建的 proxy-blacklist。
点击 Deploy / Save 保存绑定。
如果页面提示需要重新部署，按提示部署一次即可。

验证
在 Cloudflare 的 Worker 编辑器里确认绑定出现：

BLACKLIST_KV → proxy-blacklist
然后访问：

https://你的代理域名/https://example.com
如果 example.com 在黑名单中，会返回：

403 Forbidden: domain is blacklisted: example.com
常见问题
变量名写错：变量名必须是 BLACKLIST_KV 或 KV，否则代码读不到绑定，黑名单不会生效。
KV 的 Key 写错：必须是 blacklist。
找不到 KV 菜单：新版面板在 Storage & Databases → KV。
修改后没立刻生效：等待约 60 秒缓存过期，或重新部署 Worker 也可以清掉旧实例缓存。
