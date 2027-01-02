# Changelog

## [15.17.0](https://github.com/sec-review/security-review/compare/v15.16.1...v15.17.0) (2027-01-02)


### Features

* **connectors:** import the delivered images of Harbor from their SBOMs ([6efa69a](https://github.com/sec-review/security-review/commit/6efa69a8a6f429134aaf79ef5a77f0714405747b))
* **connectors:** propose a finding as fixed when its ticket is closed ([493f952](https://github.com/sec-review/security-review/commit/493f95281b1faa279edabfe786edee721733b36a))
* **connectors:** send the findings to Azure DevOps ([5d7d524](https://github.com/sec-review/security-review/commit/5d7d524a6de9f9a8d2c9c124870752b1b6342f24))
* **connectors:** send the notifications by e-mail ([1bc5ef5](https://github.com/sec-review/security-review/commit/1bc5ef532b5bfa96c2f6d66463503dbd4f50cc2d))
* **connectors:** send the notifications to Microsoft Teams ([3392629](https://github.com/sec-review/security-review/commit/33926297f186672fe2f8eab6f647ab1a76052390))
* **connectors:** send the notifications to Slack, Mattermost or a webhook ([0370329](https://github.com/sec-review/security-review/commit/037032959724cfe7b0de19fe1686b1ffc4dfc500))
* every word of a search must match, OR links two words ([7a09ecc](https://github.com/sec-review/security-review/commit/7a09eccadcb76aa07f5645ebfa9334aa3a74e35e))
* list the vulnerable packages of the projects with the version to upgrade to ([9e5d8e8](https://github.com/sec-review/security-review/commit/9e5d8e85592afe16f1cfe58f17ff322d5c887b69))
* paquets vulnérables, notifications, KEV/EPSS, retour des tickets, Azure DevOps et Harbor ([424f367](https://github.com/sec-review/security-review/commit/424f36715f3e384fcb9fba1422a6d51eca1f1189))
* search any of the words, or an exact text between double quotes ([122e910](https://github.com/sec-review/security-review/commit/122e91083899d68c0a928b42d557bcb81e874c5f))
* tell which vulnerabilities are exploited (CISA KEV) or likely to be (EPSS) ([252a940](https://github.com/sec-review/security-review/commit/252a940f01e7bb1a5c3df9f244cf7b5fbbc80d2b))
* **web:** announce the critical vulnerabilities an OSV update reveals ([2ff24c9](https://github.com/sec-review/security-review/commit/2ff24c940e49028f0a839c1db82265cc123802dd))
* **web:** bell with what needs the attention of the user ([70131a0](https://github.com/sec-review/security-review/commit/70131a0bc31eaae071b2ef5058c15807641501fb))
* **web:** search numbers and rules without the "#" ([6d85c1e](https://github.com/sec-review/security-review/commit/6d85c1ecea40b33aa08632e46121ef5054a41b8f))
* **web:** turn on the exploitation data (KEV, EPSS) on the OSV database page ([422ce77](https://github.com/sec-review/security-review/commit/422ce7787ae9b3e7c87e40bb6f5763c7269b369d))


### Bug Fixes

* **advisories:** a malformed KEV or EPSS file no longer fails the whole OSV update ([ce1db86](https://github.com/sec-review/security-review/commit/ce1db86493eaf1f6bcccc9ea612ae7b24541a151))
* ignore the case of accented letters in the searches on SQLite ([16f56aa](https://github.com/sec-review/security-review/commit/16f56aa29c9e929ec48eb566afd577057c6ba55b))
* **web:** refresh the counts of the Findings tabs with the list ([1e92101](https://github.com/sec-review/security-review/commit/1e92101abca10318fbf31181cce7448ee0be4c4e))


### Documentation

* **ide:** say that the whole codebase review runs on the default branch ([aa36fd8](https://github.com/sec-review/security-review/commit/aa36fd8e43e6c070c1d90b29ad50fa0f257549b5))

## [15.16.1](https://github.com/sec-review/security-review/compare/v15.16.0...v15.16.1) (2026-12-31)


### Bug Fixes

* **web:** call the AI that reviews the code an agent ([6fff5c7](https://github.com/sec-review/security-review/commit/6fff5c7210593a9c08f99695017205649ac8d351))


### Documentation

* make the everyday pages practical and move the details to Advanced ([83ab8ff](https://github.com/sec-review/security-review/commit/83ab8ff3b65e1cc95853362019c2ac2e8b66abad))
* rendre la documentation pratique au quotidien ([2244e5e](https://github.com/sec-review/security-review/commit/2244e5e94d40d610cee817e7ae5da407c82b1b81))

## [15.16.0](https://github.com/sec-review/security-review/compare/v15.15.0...v15.16.0) (2026-12-31)


### Features

* add rules and checklists for the web frameworks ([35226b7](https://github.com/sec-review/security-review/commit/35226b74b00d6b4f6a77a50f0eda07834d5566da))
* create the project when linking an application from Artifactory ([9d202df](https://github.com/sec-review/security-review/commit/9d202dfa242f7c616401cc9b94b1b41146d609aa))
* import delivered applications from Artifactory, and add rules for the web frameworks ([00acab3](https://github.com/sec-review/security-review/commit/00acab366ba2773b66f2ffacd2c8f04a21892816))
* import the delivered applications from Artifactory in the web interface ([839d4eb](https://github.com/sec-review/security-review/commit/839d4eb2527132cc22be6b2399a926acbed04650))
* import the dependencies of applications already delivered ([2b038da](https://github.com/sec-review/security-review/commit/2b038daf6173d00c039f5817ca43d59d11bd9cc2))
* link the applications of Artifactory in bulk and follow their production version ([f45a32d](https://github.com/sec-review/security-review/commit/f45a32d6e5c3c536ad96a784393f68e12600d275))

## [15.15.0](https://github.com/sec-review/security-review/compare/v15.14.0...v15.15.0) (2026-12-31)


### Features

* **ci:** scan the dependencies with scan-codebase --with-deps ([11a83b8](https://github.com/sec-review/security-review/commit/11a83b878973b97ba7a4c0332842b00cb449ab9a))
* **web:** export the vulnerabilities as CSV and fold their projects ([c16ee41](https://github.com/sec-review/security-review/commit/c16ee41e7e8c716046843b6dfdbda8eb18f33323))
* **web:** filter the vulnerabilities by project and show their CVSS score ([0487ba1](https://github.com/sec-review/security-review/commit/0487ba11afb4278b2b683e3ffc25cc18d0bb9163))
* **web:** search the vulnerability database and list the projects affected ([bc51c3e](https://github.com/sec-review/security-review/commit/bc51c3e4a22bb920c89e4022d9b7c27474d0c9db))
* **web:** show the estimated risk and the vulnerable components of a project ([23684f7](https://github.com/sec-review/security-review/commit/23684f71933c4dc6bbb318c373af6468a7c5e2ed))


### Documentation

* give the documentation site the cobalt identity ([0fd3798](https://github.com/sec-review/security-review/commit/0fd379830f0c8795761b4dbb451bb269197be43f))

## [15.14.0](https://github.com/sec-review/security-review/compare/v15.13.0...v15.14.0) (2026-12-30)


### Features

* describe an application and show what to do on the page of its project ([83a0eb9](https://github.com/sec-review/security-review/commit/83a0eb9658e04a91ef8bf5084dd9c3aa8d5bc15e))
* describe an application and show what to do on the page of its project ([aa50461](https://github.com/sec-review/security-review/commit/aa50461a4259f10ec4794096e65c631fb3e2fc86))


### Documentation

* tell which VS Code settings apply in a remote window ([3ce974f](https://github.com/sec-review/security-review/commit/3ce974fa86f49094e1c9dfb80af4fc3a4913de37))

## [15.13.0](https://github.com/sec-review/security-review/compare/v15.12.0...v15.13.0) (2026-12-29)


### Features

* propose a status from a justified secreview:ignore marker ([eaa5420](https://github.com/sec-review/security-review/commit/eaa54207afa555d513d74154eb78994370301c88))
* **web:** list the OAuth applications with their users in one table ([f437ba2](https://github.com/sec-review/security-review/commit/f437ba234763bd7d14a0ab678759f554288de871))


### Bug Fixes

* accept every end of an HTML comment after a marker reason ([5edaf94](https://github.com/sec-review/security-review/commit/5edaf948830eef833ee7a2dec2a95891990541cd))
* count a login attempt before checking its password ([505b08d](https://github.com/sec-review/security-review/commit/505b08d283a857dbc4cc3d98cc5fefa53625f1dc))
* **ide:** ignore the branches created from the current one as its base ([71897bc](https://github.com/sec-review/security-review/commit/71897bca40582e4326abe7745fa2ed44f4c13a30))

## [15.12.0](https://github.com/sec-review/security-review/compare/v15.11.0...v15.12.0) (2026-12-29)


### Features

* refresh the editors when a report is saved ([47f7de0](https://github.com/sec-review/security-review/commit/47f7de0682a66933b42de1fe40284e2b0c709e56))


### Bug Fixes

* **dev:** add limit for builder cache ([b072067](https://github.com/sec-review/security-review/commit/b072067775e31b3e3259d23a900bcdd70b10523f))
* **dev:** install the Git hooks from a linked worktree too ([07fa23b](https://github.com/sec-review/security-review/commit/07fa23bb3c75de31e019e2eeaf5a899f854a9394))
* **dev:** judge the pushed commit when the branch moves during a push ([16beff4](https://github.com/sec-review/security-review/commit/16beff4ec97ef8babb685e2d724a4a9b4b0420da))
* **dev:** Update devcontainer ([38a7406](https://github.com/sec-review/security-review/commit/38a7406e74b9fac80c4f322a1ae84367711b88b9))


### Documentation

* describe the Restart server command of the VS Code extension ([e3cf063](https://github.com/sec-review/security-review/commit/e3cf063edd270cbf12dc18b04ba26ab7cb82f1d4))
* describe the VS Code windows with several folders ([1a003e6](https://github.com/sec-review/security-review/commit/1a003e6522f20aec40002680b1aaf3308b55be9c))

## [15.11.0](https://github.com/sec-review/security-review/compare/v15.10.1...v15.11.0) (2026-12-28)


### Features

* queue the codebase scans so that each one gets its turn ([21a0330](https://github.com/sec-review/security-review/commit/21a03309371110547bb2bfab9a5620d777d6dade))
* queue the codebase scans so that each one gets its turn ([f1b788a](https://github.com/sec-review/security-review/commit/f1b788a391d893a3f5375e8a9a444a59f2e1db62))
* report the code scans where OpenGrep gave up rules, and let a policy block them ([3a58cbe](https://github.com/sec-review/security-review/commit/3a58cbe9d209b068a5bbbbc37c9e6c62a86cbd24))
* reuse the result of a recent codebase scan of identical files ([0aa2d85](https://github.com/sec-review/security-review/commit/0aa2d85213877bbc67de969dbddfcefdc6e1294b))


### Bug Fixes

* keep trying a scan whose turn has come on a busy controller ([20592ca](https://github.com/sec-review/security-review/commit/20592cae4332c9b5a2689dbb7947887c60776c3a))
* log the rules OpenGrep gives up for lack of memory or time ([3d1ebaf](https://github.com/sec-review/security-review/commit/3d1ebafa3c4e9f45ee234f54d19881635050a0e1))
* read SECREVIEW_CONTROLLER_URL on the scan engines ([488e34d](https://github.com/sec-review/security-review/commit/488e34d2c8144c382a79290e456003a449ba8627))
* tell that a scan request is too large instead of a connection reset ([9cf22b2](https://github.com/sec-review/security-review/commit/9cf22b29332078959aca7eb25fa96bc3bd63a82c))
* wait 15 minutes for the answer of a scan in security-review-ci ([6ed3055](https://github.com/sec-review/security-review/commit/6ed30556996c3b427d19135507eb318ffd8274d4))
* **web:** do not ask to confirm an unknown exposure ([fc35565](https://github.com/sec-review/security-review/commit/fc35565bcfb87a520701919caa8ee446c69ea870))


### Documentation

* estimate the AI review again on the alerts of the current scan ([92111d7](https://github.com/sec-review/security-review/commit/92111d707d0a2d2caf6bb44649702453bd7cf939))
* explain several Controller servers behind a load balancer ([a715671](https://github.com/sec-review/security-review/commit/a71567170ac5ee06c74d29c8d4e191a0a70ed61a))
* measure the detection and the scan times again, with a reusable script ([8497c53](https://github.com/sec-review/security-review/commit/8497c535871e5f694dc4eaa0534a09938844d651))

## [15.10.1](https://github.com/sec-review/security-review/compare/v15.10.0...v15.10.1) (2026-12-27)


### Bug Fixes

* look for new versions in the sec-review GitHub repository ([edeabb0](https://github.com/sec-review/security-review/commit/edeabb08c83e13e8c98f5310fb4e101ec8db5833))

## [15.10.0](https://github.com/cyr-ius/security-review/compare/v15.9.0...v15.10.0) (2026-12-26)


### Features

* add an internal reference to the identity card of a project ([39e812b](https://github.com/cyr-ius/security-review/commit/39e812b7d1a38fb976e9d12c254dc4d18a73133b))
* **mcp:** ask agents to read the agents standards first in a session ([3ff113f](https://github.com/cyr-ius/security-review/commit/3ff113ff7dfef87fb4722615b501ab1c63e14b50))
* **mcp:** return the review method from request_project ([2eab214](https://github.com/cyr-ius/security-review/commit/2eab2140211d04e33f2b2b0599c235141ccdae00))
* **reports:** show the duration of reviews and scans ([bc53bd1](https://github.com/cyr-ius/security-review/commit/bc53bd1b8161ad52a5cd3bc4c48fe3f10a4c3880))
* **web:** add the identity card of the project to the PDF report ([c3ebf09](https://github.com/cyr-ius/security-review/commit/c3ebf098de0c50fdf5ec0294027492b03f66f0f5))
* **web:** show the agent guidance on the standards page ([e174ef8](https://github.com/cyr-ius/security-review/commit/e174ef8b9d3fb496b61dfd6a8dc108ca4e8d17c9))


### Bug Fixes

* **mcp:** ask for the identity card as soon as a project is created or joined ([e32d7a3](https://github.com/cyr-ius/security-review/commit/e32d7a313c950fa6e08742e6ee1fade86aee8f78))
* **rules:** reduce the false positives of the Python log injection rule ([4c8d22d](https://github.com/cyr-ius/security-review/commit/4c8d22d5efaf9d5cc33713fc41cf4d7bd9b58434))

## [15.9.0](https://github.com/cyr-ius/security-review/compare/v15.8.0...v15.9.0) (2026-12-26)


### Features

* add the identity card of a project and its WAF recommendations ([94b071c](https://github.com/cyr-ius/security-review/commit/94b071c1ab764e2799bb6bb3430500beeb1dc45e))
* **mcp:** tell the agent what blocks the security gate ([3989518](https://github.com/cyr-ius/security-review/commit/398951800c36ee49b492c8c0bcb10c9c5403fbf1))
* **web:** show the pending proposals at the top of the page of a project ([0122d46](https://github.com/cyr-ius/security-review/commit/0122d46086772c76b67c3c80cb4c4b346d428ba5))


### Bug Fixes

* **web:** fold or unfold the rows with the select all box of the findings ([00dde75](https://github.com/cyr-ius/security-review/commit/00dde75faa937bc4d6e464304b9a512cc72dbf78))
* **web:** show the findings to fix of a policy that block the gate ([1e33e49](https://github.com/cyr-ius/security-review/commit/1e33e495536cd487735126d23b69f0d12120f8fc))


### Documentation

* **ide:** describe the review before the push and deprecate reviewOnCommit ([901219c](https://github.com/cyr-ius/security-review/commit/901219c796710b81a7b7c0e930039ea2fbfcb2db))
* remove the mentions of the features dropped in 15.0.0 ([0d30768](https://github.com/cyr-ius/security-review/commit/0d30768bb3c10f8396b2e8303e3e051d5615bb54))
* serve the documentation from docs.security-review.net ([136acc6](https://github.com/cyr-ius/security-review/commit/136acc64109ecb89d9735047ab3b5f34a3be8b0d))

## [15.8.0](https://github.com/cyr-ius/security-review/compare/v15.7.0...v15.8.0) (2026-12-26)


### Features

* **checklists:** add exceptional conditions to every review (OWASP A10:2025) ([c50eecc](https://github.com/cyr-ius/security-review/commit/c50eeccb201e4753a93e619eddbd9a6ce581090c))
* export the security frameworks page as a PDF report for auditors ([01a44bb](https://github.com/cyr-ius/security-review/commit/01a44bb16be34bc4b2f5ccf9a5a14264b94f6a34))
* list the findings that block the gate on the page of a project ([f1b0286](https://github.com/cyr-ius/security-review/commit/f1b0286071afe3a78033639285d9dccb3869a90e))
* **rules:** detect mishandled exceptional conditions (OWASP A10:2025) ([dbf11ea](https://github.com/cyr-ius/security-review/commit/dbf11eabc2dc913601a4689221fca8b07b60dc58))
* **web:** fold the blocking findings and move the members to the bottom ([46cd8cc](https://github.com/cyr-ius/security-review/commit/46cd8ccfc3f84a02188e62f7c2b63996716215e2))
* **web:** give the security frameworks their own page ([a571a4b](https://github.com/cyr-ius/security-review/commit/a571a4b07b844ba6ec110c94aa353b74031c4bd3))
* **web:** move the All reports button to the Findings page ([07b4398](https://github.com/cyr-ius/security-review/commit/07b43983131cc63d8c74f24267c9a8ed9c40b699))
* **web:** move the SARIF export to the footer of the security gate card ([5d019e1](https://github.com/cyr-ius/security-review/commit/5d019e1ffed81700719e900cd3625d927726bdbc))
* **web:** show the blocking findings right under the security gate ([429cd1d](https://github.com/cyr-ius/security-review/commit/429cd1dba03a124ebe4e66591857669dfc1eb2fa))
* **web:** show the refresh buttons as an icon alone ([d31657a](https://github.com/cyr-ius/security-review/commit/d31657af8b26716c5f7238095ad8909d8fdd4114))
* **web:** summarize a project against security frameworks ([64e96e0](https://github.com/cyr-ius/security-review/commit/64e96e011d5b8b43905ad7c7c9a8a84f7617a42e))
* **web:** summarize a project against security frameworks ([b413c39](https://github.com/cyr-ius/security-review/commit/b413c3934bac13bfac56f54a6d9d89f368de8aef))


### Bug Fixes

* **web:** align the refresh button with the height of its neighbors ([0ee8ffc](https://github.com/cyr-ius/security-review/commit/0ee8ffc4b09f02b1b359990b8d5bc1136b950718))
* **web:** route the engine links around the other scan engines ([c8c66c0](https://github.com/cyr-ius/security-review/commit/c8c66c0701b63c5886a688c54dcda4dbeb3a8c32))

## [15.7.0](https://github.com/cyr-ius/security-review/compare/v15.6.0...v15.7.0) (2026-12-24)


### Features

* **web:** browse the projects and triage the findings with the keyboard ([47c25f6](https://github.com/cyr-ius/security-review/commit/47c25f6328c130feca0caf6eafdd4869b83c72dc))
* **web:** gather the findings and the risk acceptances in one page ([7c6982f](https://github.com/cyr-ius/security-review/commit/7c6982faba5640d4e6f91a71c5c76d3ac03f46cf))
* **web:** scroll the long lists in their table instead of the page ([bf1516e](https://github.com/cyr-ius/security-review/commit/bf1516e76a08820591f918cccd68c6f008237041))
* **web:** search the lists from the field of the top bar ([c2c99e7](https://github.com/cyr-ius/security-review/commit/c2c99e7b9f0be19f5c3dc8c14675714aa4f184fc))
* **web:** set the periodic codebase review only in the security policy ([eaeeb78](https://github.com/cyr-ius/security-review/commit/eaeeb78e90e5eef2ef93cffdc7e36f0c2666ee79))
* **web:** show the count of a list next to its search ([8a1137c](https://github.com/cyr-ius/security-review/commit/8a1137cada3f0102e27dfdc943599f0ce123c00c))
* **web:** show the security gate first among the cards of a project ([c5cd68a](https://github.com/cyr-ius/security-review/commit/c5cd68afb4b7e2ee7ce43ad4325234f002c15535))


### Bug Fixes

* **lsp:** apply the minimum severity to the status bar count ([3055859](https://github.com/cyr-ius/security-review/commit/3055859fccbe6e680e09631e3ca0452eac501e44))
* **policies:** count the projects that follow the default policy ([c57898b](https://github.com/cyr-ius/security-review/commit/c57898b305a4ce0db1a56f7bf5d4fb44586b2647))
* **rules:** reduce the false positives of the Python log injection rule ([52fcceb](https://github.com/cyr-ius/security-review/commit/52fccebc5356285bb85563fe1a0bfe943df7b416))
* **web:** drop the misleading note about the default policy of a project ([690399f](https://github.com/cyr-ius/security-review/commit/690399f423cd2aede37559c30de3028d5fc98e68))
* **web:** refresh the codebase review card when the policy of the project changes ([126bc85](https://github.com/cyr-ius/security-review/commit/126bc856e82bcac3bbb09e064f428722e26fb168))

## [15.6.0](https://github.com/cyr-ius/security-review/compare/v15.5.0...v15.6.0) (2026-12-24)


### Features

* **checklists:** add the auth and llm checklists and three shared items ([62597e3](https://github.com/cyr-ius/security-review/commit/62597e37afef2a439c9e10b47d88235f672e8bd8))
* **checklists:** add the privacy checklist and four api items ([d48355d](https://github.com/cyr-ius/security-review/commit/d48355ddb03c455f8ee1957888d6e94ed16b3452))
* **checklists:** complete the kotlin, php, ruby and terraform checklists ([2ab1a43](https://github.com/cyr-ius/security-review/commit/2ab1a4309bb67a42eb40f24c7ca9814b8637bae5))
* **policies:** set the interval of the full codebase review in a policy ([c6c9e37](https://github.com/cyr-ius/security-review/commit/c6c9e3761032fc1d1bda5ac951b89171f817387b))
* **scan:** set the size of the file an agent scans with scan_code ([72662cf](https://github.com/cyr-ius/security-review/commit/72662cf7fe03d2ead16a87c7a95eef87526cd466))
* **server:** let the agents work without security-review-ci ([17e6a3d](https://github.com/cyr-ius/security-review/commit/17e6a3d2d298e7b3596c199582aea18d2dcc114a))
* **web:** ask the administrators to install an urgent security update ([a156ffb](https://github.com/cyr-ius/security-review/commit/a156ffbdb53fd05b669c1baa212982eaa6bdb367))
* **web:** choose the scans of the agents on the Activity page ([9640b13](https://github.com/cyr-ius/security-review/commit/9640b1307229dbe06612b01cd58271e9534aae9a))
* **web:** move the report language to the settings of the agents ([a8e1ed3](https://github.com/cyr-ius/security-review/commit/a8e1ed3360bdf8e14c15b40e90b463367f3ded97))


### Bug Fixes

* **deps:** bound the expansion of pom.xml properties ([5ce4b3d](https://github.com/cyr-ius/security-review/commit/5ce4b3dfaf25b9b713b9a676b6c89fa8ff6f2309))


### Documentation

* **agents:** fix two typos in the expected skills ([2e0d3e4](https://github.com/cyr-ius/security-review/commit/2e0d3e4d9161de8d541a2fb05abcfa48647d9ad5))
* **agents:** state the skills expected of the agents ([cc5fcbf](https://github.com/cyr-ius/security-review/commit/cc5fcbf9b8db4efafecebceac51dec2fb5d04968))

## [15.5.0](https://github.com/cyr-ius/security-review/compare/v15.4.2...v15.5.0) (2026-12-23)


### Features

* **mcp:** scan a change with its neighbours or from its git diff ([8d79386](https://github.com/cyr-ius/security-review/commit/8d793866bcd497ba671f04da09733d1c0e607fcd))
* **mcp:** test a proposed OpenGrep rule and look for variants of an issue ([929230f](https://github.com/cyr-ius/security-review/commit/929230f992737046acea2e48931949875ea0efd6))
* **prompts:** pick the scan that fits the change in security-review ([3d8b089](https://github.com/cyr-ius/security-review/commit/3d8b089344dea05cff9d977e0359c3a426e15842))


### Bug Fixes

* **auth:** bind the editor sign-in to its Controller server ([c0538ab](https://github.com/cyr-ius/security-review/commit/c0538abca0b7ed7621962456c9e2d7f5498b0d41))
* **mcp:** scan changes with scan_code and keep scan_codebase for whole reviews ([b0d3cbe](https://github.com/cyr-ius/security-review/commit/b0d3cbe8872d552c5e09a99e0de1170fcb770acb))
* **web:** leave the info findings out of the review button count ([23c54b1](https://github.com/cyr-ius/security-review/commit/23c54b18cf86b27f5565b06cbb3d5286e1bfb813))

## [15.4.2](https://github.com/cyr-ius/security-review/compare/v15.4.1...v15.4.2) (2026-12-23)


### Bug Fixes

* **auth:** share the editor sign-in between its windows ([57e2f65](https://github.com/cyr-ius/security-review/commit/57e2f65073f464a0a5ff8162ea6ee59839b6a2f6))
* **web:** make a pinned default branch read-only ([d54bd80](https://github.com/cyr-ius/security-review/commit/d54bd80ec03d11934227f57f1f4e03a7cbf0f40d))


### Documentation

* **ide:** describe the sign-in shared by the IntelliJ projects ([26f1ae0](https://github.com/cyr-ius/security-review/commit/26f1ae0938d589f83f1de5a91718fbecb6aaf112))

## [15.4.1](https://github.com/cyr-ius/security-review/compare/v15.4.0...v15.4.1) (2026-12-23)


### Bug Fixes

* **ci:** mark the dependency scan of a modified tree as not exact ([62e2d4b](https://github.com/cyr-ius/security-review/commit/62e2d4bafa19fafcf64d7ed0fe10f1078494cbbb))
* **mcp:** save the fallback scan of the codebase-review prompt ([c5b29df](https://github.com/cyr-ius/security-review/commit/c5b29df1de4ef3e882e04f2d0d122e8b09cd154d))
* **oidc:** reserve the test of the OIDC settings for administrators ([8b94886](https://github.com/cyr-ius/security-review/commit/8b94886bbe17909847bdfc3eb82f5b7145284718))

## [15.4.0](https://github.com/cyr-ius/security-review/compare/v15.3.0...v15.4.0) (2026-12-22)


### Features

* **api:** compare dependency snapshots in the New Code gate route ([ef3155b](https://github.com/cyr-ius/security-review/commit/ef3155bd5be429224ad80d9cb75b3102b93a2475))
* **ci:** compare the dependency snapshots in the diff-aware gate ([1a4bc2a](https://github.com/cyr-ius/security-review/commit/1a4bc2a8b141645d4882978afdac3a6da82438a5))
* **ci:** scan the missing base of the diff-aware gate with --with-base ([2620255](https://github.com/cyr-ius/security-review/commit/26202554c51b3a583bb4e7e77ed8a69a1e0d6770))
* **deps:** keep the dependency inventory of a saved dependency scan ([fa8f2a3](https://github.com/cyr-ius/security-review/commit/fa8f2a3b8d1a0d5beb5e48c6fc883155c4a3355f))
* **gate:** classify dependency findings in the diff-aware gate ([2a56109](https://github.com/cyr-ius/security-review/commit/2a561096331011c73c0792d77b397299b410d81e))
* **gate:** keep only exact snapshots in the diff-aware gate ([7693b56](https://github.com/cyr-ius/security-review/commit/7693b56827167aa84eca66e8bc221624d7c1c1c5))
* **mcp:** accept a scan language in get_review_checklist ([bdda431](https://github.com/cyr-ius/security-review/commit/bdda43166faabe55f4b361ee49c15cc95d6d9679))
* **mcp:** point the agent to the New Code evaluation and to clean-tree scans ([cba653f](https://github.com/cyr-ius/security-review/commit/cba653fdfabbd9da619c327470c27759c88399bb))
* **projects:** count only codebase reviews of the default branch ([118d8ac](https://github.com/cyr-ius/security-review/commit/118d8ac64d0c6242a0f673125428b530cf3e97dc))
* **web:** show the dependency comparison of a New Code evaluation ([a7f4ab7](https://github.com/cyr-ius/security-review/commit/a7f4ab7a48fda4af1f8b2951bc5dd1b88cf48dc6))


### Bug Fixes

* **ci:** explain a blocked gate on stderr ([79d38f5](https://github.com/cyr-ius/security-review/commit/79d38f5395e8b8d923995916d646760b5acea5ce))
* **deps:** mask the names and versions of a stored dependency inventory ([c685c5c](https://github.com/cyr-ius/security-review/commit/c685c5c2513c17af34efcf7c99b3297f0ae92cf1))
* **gate:** bound the exclusions recorded with a scan and their reason ([518509b](https://github.com/cyr-ius/security-review/commit/518509bf74966f82175a63a40e3bffe6ddc52929))
* **hooks:** read .env and .venv of the main tree when pushing from a worktree ([b07848f](https://github.com/cyr-ius/security-review/commit/b07848fb39d16f98fd03b55c1e0bb74cd6e669a1))
* **hooks:** save the dependency scans the pre-push gate compares ([98e9456](https://github.com/cyr-ius/security-review/commit/98e9456f611e9624c074484ce8b36be46c87dffe))
* **hooks:** scan the commits of the pre-push gate in detached worktrees ([a99746c](https://github.com/cyr-ius/security-review/commit/a99746c8b245b52fd6040438bc93e3dc21c31eb2))
* **ide:** ignore the deleted branches when finding the base branch ([571bf6a](https://github.com/cyr-ius/security-review/commit/571bf6ac330fa54f30377400cbb93fbd660ac896))
* **ide:** report a refused token as not signed in ([5b9e0c6](https://github.com/cyr-ius/security-review/commit/5b9e0c6ed649bd9765325d658dda5e7a7de67fa0))
* **sarif:** export every open finding that shares a fingerprint ([cdb1043](https://github.com/cyr-ius/security-review/commit/cdb1043eec3fb32f969594d3d25398ce67acf6a0))


### Documentation

* **ci:** document the dependencies in the diff-aware New Code gate ([5315fc3](https://github.com/cyr-ius/security-review/commit/5315fc3566f8af24645912458fa60e6a89b0264e))
* **ci:** explain how to initialize a project and the New Code gate ([cb85d33](https://github.com/cyr-ius/security-review/commit/cb85d33990bba4d17a95c33170c42a28430791a9))
* **ide:** say that the report is read-only in VS Code ([f7f34e2](https://github.com/cyr-ius/security-review/commit/f7f34e219124725e688931de42a13e9285873758))
* **ide:** set the machine scoped VS Code settings in the user settings ([def6b7b](https://github.com/cyr-ius/security-review/commit/def6b7b4b9a745b1688471c9f58ffc31a7bafe13))
* present the OpenGrep engine as a SAST and align its limits ([03ddba5](https://github.com/cyr-ius/security-review/commit/03ddba5790284bc728c38aa7feddf44905958491))
* **projects:** note how a known default branch affects past reviews ([39f6755](https://github.com/cyr-ius/security-review/commit/39f67556cce9f1a9b9468bdaedb317aa090ad2ee))

## [15.3.0](https://github.com/cyr-ius/security-review/compare/v15.2.0...v15.3.0) (2026-12-22)


### Features

* add diff-aware pre-push gate and handle missing evaluation ([1579b41](https://github.com/cyr-ius/security-review/commit/1579b41a4f56908f4d642b0ad4e6d9f3e362183b))
* **ci:** choose the branch mode of the diff-aware gate without a pull request target ([a2dcf9f](https://github.com/cyr-ius/security-review/commit/a2dcf9fd4923dabb3a3bedd9bb0bf18eb95310fc))
* **ci:** compare a push job with the commit before the push in the diff-aware gate ([124b258](https://github.com/cyr-ius/security-review/commit/124b258172db538eb0390ea20ab5824090a0db3d))
* **ci:** make the Overall Code condition opt-in with --overall ([413c680](https://github.com/cyr-ius/security-review/commit/413c6807a9cfd690afbfa2b0d75757eacea9a583))
* **ci:** name the project after the repository when --project is not given ([a727d15](https://github.com/cyr-ius/security-review/commit/a727d156ad9605753d195263b1975fdbdfc3dc8d))
* **ci:** set the New Code baseline from a period with --new-code-period ([e505e79](https://github.com/cyr-ius/security-review/commit/e505e799321e7fc500b0016f850fc37f7c075628))
* **ci:** skip the scan of a commit already saved with --skip-if-saved ([7ebb125](https://github.com/cyr-ius/security-review/commit/7ebb1251743ced245008195aacbf8f1a099bb785))
* **gate:** fall back to the nearest scanned ancestor of the merge base ([e7c8b74](https://github.com/cyr-ius/security-review/commit/e7c8b744ebddaa1ae197fd01c2fcf94f5b8b44ba))
* **gate:** keep the merge base of a fallback in the New Code evaluation ([3d7d122](https://github.com/cyr-ius/security-review/commit/3d7d122d2de2315b264bc99735ef0a2d03b00af5))
* **ide:** send the New Code verdict of HEAD in the LSP status ([2af547d](https://github.com/cyr-ius/security-review/commit/2af547d5634e04cdfdaef5de4af71339237d7e5b))
* **mcp:** read the New Code evaluation of a commit with get_new_code_evaluation ([ffec8eb](https://github.com/cyr-ius/security-review/commit/ffec8eb8463169360c890f6c2c37871003d38b8f))
* **metrics:** expose the New Code verdicts of the diff-aware gate ([95ce6e1](https://github.com/cyr-ius/security-review/commit/95ce6e1bbc39228dd570451e4c08cfa8e11bcfa8))
* **retention:** purge old New Code evaluations and bound their stored diff ([b896266](https://github.com/cyr-ius/security-review/commit/b896266ffca1da9c7c41fb3a22172f4ae4ccee10))
* **web:** show the fallback, skipped files and diff size of a New Code evaluation ([d6d1bd4](https://github.com/cyr-ius/security-review/commit/d6d1bd42c8471a7a6f7231b970bc8db29b5585cb))


### Bug Fixes

* **api:** declare and filter every field of the New Code responses ([632eb2e](https://github.com/cyr-ius/security-review/commit/632eb2e23c5a5085b179df5b726667753c07e32c))
* **ci:** parse the diff of the diff-aware gate hunk by hunk ([a6e8710](https://github.com/cyr-ius/security-review/commit/a6e87109da56ba90f4322f4b1a81f2e6e5314265))
* **ci:** tolerate a Controller server without the gate/new-code/base route ([b130ffc](https://github.com/cyr-ius/security-review/commit/b130ffc1c06e156176333a9cb108e504afa3b5cf))
* continue diff-aware gate after blocked scans ([d46362e](https://github.com/cyr-ius/security-review/commit/d46362eaf9b0a8b00b9371f64ad8b0ba0f9afd8b))
* **gate:** judge snapshot completeness on the files of the diff only ([0b26797](https://github.com/cyr-ius/security-review/commit/0b26797aa9fd481aee4cd63414a8cdbe34758954))
* **gate:** judge untouched findings as existing in the diff-aware gate ([d17f32d](https://github.com/cyr-ius/security-review/commit/d17f32de83fe2acc93e504316777b4841f223e54))
* **locale:** translate to english ([df1c1d9](https://github.com/cyr-ius/security-review/commit/df1c1d9289709ca580995a8aa4b53cf9dbd6f43e))
* **script:** add name ([5ad2f57](https://github.com/cyr-ius/security-review/commit/5ad2f571e4ecd0aa17a7d4e824653a247dd80ac2))
* **script:** enable execute mode ([e05d6a5](https://github.com/cyr-ius/security-review/commit/e05d6a5b398d77bda72987b92b845c97e1b8d11f))
* **script:** judge every pushed commit in the pre-push gate ([4bcc27f](https://github.com/cyr-ius/security-review/commit/4bcc27fc18d56c43870d36abc69dda2d852df5d0))
* **script:** load gate credentials from .env and exclude rule fixtures ([847e421](https://github.com/cyr-ius/security-review/commit/847e4212e940f3c362cd841fa972a20217233209))


### Performance Improvements

* **gate:** read two columns when looking for a base snapshot ([c2b76c6](https://github.com/cyr-ius/security-review/commit/c2b76c66ddd5f15a12208a46e1e8b50b7008ddc1))


### Documentation

* **api:** give the fallback threshold of the gate route as the findings to fix ([331956b](https://github.com/cyr-ius/security-review/commit/331956b5c90dd75605d255f504a9294df0edc5be))
* **ci:** describe the fallback threshold of the scans as the findings to fix ([cf54335](https://github.com/cyr-ius/security-review/commit/cf54335b8169d0178b049821cfa3694404c3db1c))
* **ci:** document the automatic branch mode and the commit before the push ([a78d188](https://github.com/cyr-ius/security-review/commit/a78d1882706a0f9811add4e8d8ac8ce1d9ac1371))
* **ci:** document the New Code routes, --skip-if-saved, --base-commit and the lsp OAuth sign-in ([2ffaca2](https://github.com/cyr-ius/security-review/commit/2ffaca2ec399f8613144b02773545d570bbbdb05))
* **ci:** make the diff-aware New Code gate the typical pipeline ([116f858](https://github.com/cyr-ius/security-review/commit/116f85895300c3a115b9c2b1eda0288efe485ab6))
* **ide:** describe the New Code verdict in the status bar of the extensions ([243b777](https://github.com/cyr-ius/security-review/commit/243b77784792acec257d725b930bdb10e2d20d6b))

## [15.2.0](https://github.com/cyr-ius/security-review/compare/v15.1.0...v15.2.0) (2026-12-22)


### Features

* integrate diff-aware New Code quality gate into dev ([d381461](https://github.com/cyr-ius/security-review/commit/d38146138cab3f732f3dbfa8ec6854a81fce50da))
* log enabled OpenGrep scan engines ([58f2368](https://github.com/cyr-ius/security-review/commit/58f2368624f8782eb605212759b579d440d8d8e3))


### Documentation

* document standalone branch gate mode ([399ccd9](https://github.com/cyr-ius/security-review/commit/399ccd974352f32359aebfea6e7a8bd4949213bf))

## [15.1.0](https://github.com/cyr-ius/security-review/compare/v15.0.0...v15.1.0) (2026-12-22)


### Features

* add diff-aware finding classifier ([6949a3c](https://github.com/cyr-ius/security-review/commit/6949a3c7899981cca5cde73058e3ffbe7f8b081c))
* carry taint evidence into stored findings ([91e5fa1](https://github.com/cyr-ius/security-review/commit/91e5fa111d76c6f3f754945e8a409711e1de6679))
* compare taint locations against both sides of Git changes ([8c43bda](https://github.com/cyr-ius/security-review/commit/8c43bdaf3451366fa1d161596104b1c49df3dbbc))
* persist validated taint path locations with findings ([683f6af](https://github.com/cyr-ius/security-review/commit/683f6af8dee949bf702e048ac693ddb98547c1fe))
* preserve taint evidence for New Code classification ([73500a7](https://github.com/cyr-ius/security-review/commit/73500a70c885d5330acad6e4dba9cad4db406447))
* retain OpenGrep taint path locations ([34f20f3](https://github.com/cyr-ius/security-review/commit/34f20f38a580c5b649b9bfbfef8175d9f3f924cd))


### Bug Fixes

* avoid assuming changed code is unrelated without taint evidence ([dfe7fd1](https://github.com/cyr-ius/security-review/commit/dfe7fd1322780dbf510135ecc9702f0524d011b6))
* bound taint trace extraction and validate line numbers ([6a2da88](https://github.com/cyr-ius/security-review/commit/6a2da887c9f0c45072e52c23435a02121b109969))
* compare taint path identity independently of line shifts ([3ff76c9](https://github.com/cyr-ius/security-review/commit/3ff76c97e4bc72f43ca999880db90d83f92de7c2))
* normalize single Windows path separators ([ea4b4b5](https://github.com/cyr-ius/security-review/commit/ea4b4b57fd90eebda564e2039c7d877ad52ff00d))
* normalize Windows paths before validating taint evidence ([10b12cb](https://github.com/cyr-ius/security-review/commit/10b12cb1e41d9856e9fc6339c946096b9f0b27a6))
* **opengrep:** parse native OpenGrep dataflow traces ([7b9bc27](https://github.com/cyr-ius/security-review/commit/7b9bc275f54ccee6df5ef80abdebd942155f31da))
* preserve taint path identity across file renames ([f51c88d](https://github.com/cyr-ius/security-review/commit/f51c88d46f7eaceeab2a5f99a698fd4a8f6dc640))
* reject drive-qualified paths in taint evidence ([2174ce0](https://github.com/cyr-ius/security-review/commit/2174ce0abeec351f043f41ce40c2bfbe714c779f))
* treat missing taint path baseline as indeterminate ([a44c29f](https://github.com/cyr-ius/security-review/commit/a44c29f0ddcfa5b2e4755cad1514209f473738cc))

## [15.0.0](https://github.com/cyr-ius/security-review/compare/v14.10.0...v15.0.0) (2026-12-21)


### ⚠ BREAKING CHANGES

* remove 15.0.0 deprecations
* rename codebase scans

### Features

* **prompts:** keep the rule id and title of a confirmed scan lead ([a5c4f16](https://github.com/cyr-ius/security-review/commit/a5c4f16bfae9ea6c2af98a13fccaa80742379ce1))
* remove 15.0.0 deprecations ([adcab49](https://github.com/cyr-ius/security-review/commit/adcab49af71c5616854894f0d5009c095b51d3b7))
* rename codebase scans ([93c5908](https://github.com/cyr-ius/security-review/commit/93c590895ef829e1644e24985dff72e5864ed87c))


### Bug Fixes

* **docker:** remove duplicate sbom and cache-from entries ([e338a46](https://github.com/cyr-ius/security-review/commit/e338a46cca2b7d59c88338a0cd2b62591f6076a3))
* **prompts:** preserve scan lead titles when localizing ([73963f0](https://github.com/cyr-ius/security-review/commit/73963f00de7d9e19ab3848a03efa569684803839))

## [14.10.0](https://github.com/cyr-ius/security-review/compare/v14.9.0...v14.10.0) (2026-12-21)


### Features

* **ci:** gate a pull request on the findings it brings (--new-only) ([18cada2](https://github.com/cyr-ius/security-review/commit/18cada250e2c7541cdeeeac5fd6d6b224cbd9913))
* **ci:** read the branch of the report from git outside a pipeline ([b77f120](https://github.com/cyr-ius/security-review/commit/b77f120d893cb4ae8e524573a8cc63060edf821f))
* **web:** show OpenGrep as a blue node icon with a legend in the activity diagram ([2b997c4](https://github.com/cyr-ius/security-review/commit/2b997c43ed58a8a4d83579a396bbc07430b7e6b9))


### Bug Fixes

* **ide:** refuse an unknown project on the IDE routes instead of showing no finding ([e17209c](https://github.com/cyr-ius/security-review/commit/e17209cbd9a063732ad77b305f94d1c9523500c0))

## [14.9.0](https://github.com/cyr-ius/security-review/compare/v14.8.0...v14.9.0) (2026-12-21)


### Features

* **ide:** inherit the findings of the base branch in the editor ([b8c1830](https://github.com/cyr-ius/security-review/commit/b8c1830d5e7e51da81c46a5841255258fce5f244))
* **ide:** show the reports without a branch next to the current branch ([51e5c45](https://github.com/cyr-ius/security-review/commit/51e5c45624545cf416e462c58abe3cdc49d414f1))


### Bug Fixes

* **ui:** leave room below the last labels of the activity diagram ([aa38cb3](https://github.com/cyr-ius/security-review/commit/aa38cb3b7d50b64972ae44908d306334b8cee855))

## [14.8.0](https://github.com/cyr-ius/security-review/compare/v14.7.0...v14.8.0) (2026-12-21)


### Features

* merge api-security-review and configuration-review into security-review ([008d55f](https://github.com/cyr-ius/security-review/commit/008d55f4a22383389e876c49caf25c7546aaf70d))


### Bug Fixes

* **ui:** place the OpenGrep marker on the edge of the activity nodes ([4689d9d](https://github.com/cyr-ius/security-review/commit/4689d9d039611a0a44fe7985a87eed90d44c00c8))


### Documentation

* **ide:** findings report of the VS Code extension and IntelliJ plugin ([1c7f107](https://github.com/cyr-ius/security-review/commit/1c7f1073193bcae847917e05dda4ec32c62bbc2d))

## [14.7.0](https://github.com/cyr-ius/security-review/compare/v14.6.0...v14.7.0) (2026-12-20)


### Features

* **lsp:** support ordered fallback branch lists ([81ef393](https://github.com/cyr-ius/security-review/commit/81ef3936d9a12212caff90103f08f64c0b7192df))
* **opengrep:** enable the cross-file analysis by default, more precise taint rules ([c6bd793](https://github.com/cyr-ius/security-review/commit/c6bd793ce4dbdd36c627f0589ab96bc5ed183e96))
* **ui:** show OpenGrep activity status ([a5ab96a](https://github.com/cyr-ius/security-review/commit/a5ab96a17ebadd10f9101c6c9de004c43df12d15))


### Bug Fixes

* **devcontainer:** corriger le montage du volume Claude dans compose.yaml ([8f046c9](https://github.com/cyr-ius/security-review/commit/8f046c9ebd9a084e92e972968e4d2f59d50f09a2))
* require branches for security reviews ([1b578df](https://github.com/cyr-ius/security-review/commit/1b578df52edba37b7f987094923021b305d0b904))

## [14.6.0](https://github.com/cyr-ius/security-review/compare/v14.5.0...v14.6.0) (2026-12-20)


### Features

* **docker:** ship OpenGrep in the single image, disabled by default ([8771013](https://github.com/cyr-ius/security-review/commit/8771013ed331986d90cffcdb695c21bda3d256ca))
* **opengrep:** OpenGrep 2.2.0 and optional cross-file taint analysis ([983e48e](https://github.com/cyr-ius/security-review/commit/983e48e8bdc6fdba919eb92c92d911331b624db2))
* **policies:** warn about a policy that lets critical or high findings through ([900c522](https://github.com/cyr-ius/security-review/commit/900c522b765a013a50067e9533397f6e07b251b0))
* the findings to fix of a security policy also fail its gate ([9c3dbef](https://github.com/cyr-ius/security-review/commit/9c3dbef256ed1bfca87b4c3d31d201c439c40f7d))


### Bug Fixes

* **deps:** delete an OSV advisory withdrawn since a previous import ([1ca1fef](https://github.com/cyr-ius/security-review/commit/1ca1fefcd2bde9b04f9ade89afc537707dd9764c))
* **examples:** target Security Review 14 in the example connector ([82c1512](https://github.com/cyr-ius/security-review/commit/82c1512a57875d8c3c6bfd0f2190db15c82620e0))
* **ide:** verdict of an editor scan judged like the gate without fail_on ([8043a57](https://github.com/cyr-ius/security-review/commit/8043a5735d06c057dc29570f548a121011940bdc))
* include git context in repository reviews ([b4d126d](https://github.com/cyr-ius/security-review/commit/b4d126dead8683c0d5e6e1838f894b18536be1e6))
* **lsp:** name the rule in the Open in Security Review quick fix ([ecce22d](https://github.com/cyr-ius/security-review/commit/ecce22d9ae9f387cf30bb4b139c1a27ef23d8669))
* **opengrep:** warn about files left out of the interfile graph, fewer taint false positives ([c4cf1e0](https://github.com/cyr-ius/security-review/commit/c4cf1e0b020f33d29758e18cf31d58788877efce))
* **policies:** keep a single default security policy under concurrent changes ([515e2bb](https://github.com/cyr-ius/security-review/commit/515e2bbc2ed1cb9208a82e963f9fb1b064222c89))

## [14.5.0](https://github.com/cyr-ius/security-review/compare/v14.4.0...v14.5.0) (2026-12-20)


### Features

* Agent Skills over MCP, and a mandatory security review (instructions and gate) ([3325633](https://github.com/cyr-ius/security-review/commit/33256338e8fa5e1bd6ca5b54f9fd18991113a392))
* **ci:** let the gate require an agent review of the change ([6d75423](https://github.com/cyr-ius/security-review/commit/6d75423ce1789a8d3cda191259f0bf172d12b129))
* **ide:** tell the editors when a full codebase review is due ([8370639](https://github.com/cyr-ius/security-review/commit/837063983b7031c51ca7b1bc0ac6ffb28f72a68a))
* **ide:** tell the editors when a full codebase review is due ([a12e285](https://github.com/cyr-ius/security-review/commit/a12e2855fe99149b0430a6f5f7dd8fe206975519))
* **lsp:** explain the findings in the editor ([b51e405](https://github.com/cyr-ius/security-review/commit/b51e4056366f9292aac4c469a2d15caf651a9442))
* **lsp:** explain the findings in the editor ([d0122f7](https://github.com/cyr-ius/security-review/commit/d0122f70bd608443d00494c00115419f4940af44))
* **lsp:** no fallback branch unless fallbackBranch is set ([dd845fc](https://github.com/cyr-ius/security-review/commit/dd845fcf0a361e1c75cca1a55cda0d2f0c29188e))
* **lsp:** no fallback branch unless fallbackBranch is set ([8c2421d](https://github.com/cyr-ius/security-review/commit/8c2421d9e7c6a41ce97ffbe332e144101aa09a42))
* **lsp:** summary of the findings by group and secreview/findings ([760f74a](https://github.com/cyr-ius/security-review/commit/760f74abf3ac669c210bc050dbad2aa10e099a1d))
* **lsp:** summary of the findings by group and secreview/findings ([d9ad52c](https://github.com/cyr-ius/security-review/commit/d9ad52c4bdd31776fcf2d962d6ffea50d953c09f))
* **lsp:** tell again on save which stored findings are hints ([3cb583c](https://github.com/cyr-ius/security-review/commit/3cb583c05b5d104955b0e10ed601d94a73300248))
* **lsp:** tell again on save which stored findings are hints ([b996c4e](https://github.com/cyr-ius/security-review/commit/b996c4eb44016ba7c2a6c8329f8a39d1dd4cfb72))
* require a security review in the MCP server instructions ([06ed6bd](https://github.com/cyr-ius/security-review/commit/06ed6bd9008e01c73fc236ea692f218201510bfa))
* serve the standards and checklists as Agent Skills over MCP ([6f50241](https://github.com/cyr-ius/security-review/commit/6f50241f0bb21d8c49f9ea5bfc419dc0ea709c2c))
* **web:** open the documentation in the interface language from the About page ([e40dd93](https://github.com/cyr-ius/security-review/commit/e40dd9361a570cede916253f68ad370daca70982))
* **web:** open the documentation in the interface language from the About page ([d25c017](https://github.com/cyr-ius/security-review/commit/d25c017408d3fea31890d66cd7c888f9b9643908))
* **web:** separate code findings from dependency vulnerabilities (SCA) ([f25bed5](https://github.com/cyr-ius/security-review/commit/f25bed5b688e9c875a9be6af72e66bab28b2e8b7))
* **web:** separate code findings from dependency vulnerabilities (SCA) ([4f3766b](https://github.com/cyr-ius/security-review/commit/4f3766be8ae0cf13d89eb8dae34256aaae2687e7))


### Bug Fixes

* **controller:** wait for the background threads to end on stop ([77d8d6c](https://github.com/cyr-ius/security-review/commit/77d8d6cdc35e5d87fc6901555daf0f02c8a93760))
* dependency category aliases in the SCA tab and gate; wait for controller threads on stop ([5b4a157](https://github.com/cyr-ius/security-review/commit/5b4a157e16c9558d293a51be69ce9bb1478bf0ab))
* **deps:** bump the MCP Python SDK to 2.4.0 ([8ccd8bd](https://github.com/cyr-ius/security-review/commit/8ccd8bd7bd7a9223d8e546cdac4161d1eba4900a))
* **deps:** bump the MCP Python SDK to 2.4.0 ([bc43af0](https://github.com/cyr-ius/security-review/commit/bc43af01d5f9113754a3424aa3235c01cf7d4c3f))
* **deps:** require the MCP SDK 2.4 that provides the Skills extension ([980be62](https://github.com/cyr-ius/security-review/commit/980be6221fc607006e29a3abd55fe9eda2500fab))
* **deps:** require the MCP SDK 2.4 that provides the Skills extension ([3543f87](https://github.com/cyr-ius/security-review/commit/3543f8797bed27a17c871f11c6ab8495344bce9a))
* **lsp:** cap secreview/findings at 5000 findings with the ci token ([8838651](https://github.com/cyr-ius/security-review/commit/88386519d5d18990e1b51a3c0102f817346b6339))
* **lsp:** cap secreview/findings at 5000 findings with the ci token ([01079ee](https://github.com/cyr-ius/security-review/commit/01079eed69a192c1977a7bb4b963d726feecd2d9))
* **web:** count the findings saved with a dependency alias as dependencies ([b6e9b31](https://github.com/cyr-ius/security-review/commit/b6e9b31f7005dc76d11c85b6776a90427847fb95))

## [14.4.0](https://github.com/cyr-ius/security-review/compare/v14.3.0...v14.4.0) (2026-12-19)


### Features

* **deps:** Packagist, RubyGems, Pub and Hex advisories and lockfiles ([b19ebb9](https://github.com/cyr-ius/security-review/commit/b19ebb9b21840f2527fbcecaa5e02fc48318c33e))
* findings to fix set by the security policies ([1944ae6](https://github.com/cyr-ius/security-review/commit/1944ae67f748ad389fafc4f0778a7fe88b3c6b35))
* gate threshold of the projects without a policy set by their findings to fix ([9ab0710](https://github.com/cyr-ius/security-review/commit/9ab071058becaf257b93fc0109597f281795c998))
* override the security policy of a project for that project alone ([1b71512](https://github.com/cyr-ius/security-review/commit/1b7151202459068d47d3629718b94e29c0c2be7c))
* project filter on the risk acceptances page ([e22994c](https://github.com/cyr-ius/security-review/commit/e22994cea9e75bcec29868cc97b2e267f4dd5a0e))
* security policies enforced by the gate ([8fa2e65](https://github.com/cyr-ius/security-review/commit/8fa2e658182eb3630d671c3f18f0e4acdec2e6fe))
* **web:** About link pinned at the bottom of the menu ([2b97617](https://github.com/cyr-ius/security-review/commit/2b9761778902bd9609678bd54dc1c5decddbf679))
* **web:** findings and project pages tweaks ([693b709](https://github.com/cyr-ius/security-review/commit/693b709dfaf76adaba729e9be120b8b3583d2e43))
* **web:** fold chevron of a risk acceptance moved to its own column ([6b69aa6](https://github.com/cyr-ius/security-review/commit/6b69aa61d24fcafa491af114750404a2352e4dd2))
* **web:** gate state of the projects ([f6f25cc](https://github.com/cyr-ius/security-review/commit/f6f25ccb286215fe6bb5cbdedb18f98764d11102))
* **web:** robot icon of a dependency group opens its card on the findings page ([52375b3](https://github.com/cyr-ius/security-review/commit/52375b3feb54d63d18f7de8b99ddef286d24800b))
* **web:** shared agent proposal of a vulnerable dependency group ([ead4ce8](https://github.com/cyr-ius/security-review/commit/ead4ce8660fae1cdda26d720220266bf7f953daf))


### Bug Fixes

* **deps:** mask URL credentials in requirement specs, npm scripts and "@" passwords ([0bbd637](https://github.com/cyr-ius/security-review/commit/0bbd637ad0d18a0e6c2e1ee47607c29c6d10690d))
* **deps:** never echo repository URL credentials in dependency scan messages ([91182f5](https://github.com/cyr-ius/security-review/commit/91182f596cd294f24af3b03bdf773a885291f1f3))
* **web:** clearer editor of the security policies ([be00639](https://github.com/cyr-ius/security-review/commit/be00639d320ce93ce3ea088ce1ab0a874c514c8d))

## [14.3.0](https://github.com/cyr-ius/security-review/compare/v14.2.3...v14.3.0) (2026-12-19)


### Features

* **web:** add the cobalt visual identity, with a picker to keep the classic one ([6599232](https://github.com/cyr-ius/security-review/commit/6599232065404d996aabec0c727ea1776d6211b5))
* **web:** move the user menu to the top bar and the display settings to My account ([7422cf7](https://github.com/cyr-ius/security-review/commit/7422cf70de1e2fc8ca2389197ff26555e6fad303))


### Bug Fixes

* **ci:** accept the --stdio flag of language clients in security-review-ci lsp ([f032258](https://github.com/cyr-ius/security-review/commit/f032258b70234706aba8b0f4e0dcc631ac069099))
* **web:** show the cobalt shield logo and the brand tagline in the sidebar ([d1df6ab](https://github.com/cyr-ius/security-review/commit/d1df6ab8180dbfbc16553ec5a2da389ca352df69))


### Documentation

* **brands:** add the logos and banners of the cobalt and classic identities ([37a6d90](https://github.com/cyr-ius/security-review/commit/37a6d9046bfba25db84798cabca44c760c2bcbd0))
* describe the agent review of each commit in the editor extensions ([ae6b015](https://github.com/cyr-ius/security-review/commit/ae6b015074a0d20fc23ebb06324a97b0f6a9c4a5))

## [14.2.3](https://github.com/cyr-ius/security-review/compare/v14.2.2...v14.2.3) (2026-12-19)


### Documentation

* add an ide/ shortcut to the IDE extensions repository ([509c755](https://github.com/cyr-ius/security-review/commit/509c7557bf539e1afd519652d5b30407b1a2e60c))
* link the editors page and the README to the IDE extensions repository ([8a1f249](https://github.com/cyr-ius/security-review/commit/8a1f249f9f90f43cef33190d283bbd175eaa3728))
* link the editors page and the README to the IDE extensions repository ([3136722](https://github.com/cyr-ius/security-review/commit/313672215c9ff05b478ded5785b2ca49d79f4c2a))
* the editors need security-review-ci 14.2.2, not 14.3.0 ([90f3bf3](https://github.com/cyr-ius/security-review/commit/90f3bf3f0ca7eeda73b7f3f1bde4faef1171a7d1))
* the editors need security-review-ci 14.2.2, not 14.3.0 ([d342199](https://github.com/cyr-ius/security-review/commit/d3421995d56bd375029a7afa9701069ca66c0bfb))

## [14.2.2](https://github.com/cyr-ius/security-review/compare/v14.2.1...v14.2.2) (2026-12-18)


### Documentation

* **ide:** add a configuration example, what the editor shows and troubleshooting ([97e294a](https://github.com/cyr-ius/security-review/commit/97e294ad78c55e8b5f42739999421638a0057fcb))

## [14.2.1](https://github.com/cyr-ius/security-review/compare/v14.2.0...v14.2.1) (2026-12-18)


### Bug Fixes

* **engines:** run OpenGrep with a UTF-8 locale ([7d5c7c9](https://github.com/cyr-ius/security-review/commit/7d5c7c9f1ca30529679a451e2250f5eb44a5e4a6))
* **engines:** run OpenGrep with a UTF-8 locale ([03bc913](https://github.com/cyr-ius/security-review/commit/03bc91315d680877015927895c8bbd434c068ac5))

## [14.2.0](https://github.com/cyr-ius/security-review/compare/v14.1.0...v14.2.0) (2026-12-06)


### Features

* Agent Skill for agents without MCP ([6bad4f5](https://github.com/cyr-ius/security-review/commit/6bad4f51185a96338accd564121f11cd8e7dc6d1))
* **ci:** record a whole review written by an agent without MCP ([9ad4bac](https://github.com/cyr-ius/security-review/commit/9ad4bac3a687808b799c114276f4c3181cdaf896))
* export the security review as an Agent Skill ([08862f2](https://github.com/cyr-ius/security-review/commit/08862f2917556912758596a7a6a160e9fdca559c))

## [14.1.0](https://github.com/cyr-ius/security-review/compare/v14.0.0...v14.1.0) (2026-12-06)


### Features

* raise the default OpenGrep fragment slots to 4 ([a7f8ef1](https://github.com/cyr-ius/security-review/commit/a7f8ef17d92b9407fb2774fbefe923e924e00429))
* réessayer un scan_code délégué quand OpenGrep est occupé ([839d54c](https://github.com/cyr-ius/security-review/commit/839d54c93c74641ae61cc8bd191346d8e569dd57))
* signaler un claim OIDC conservé contre l'avis du fournisseur d'identité ([86ee34e](https://github.com/cyr-ius/security-review/commit/86ee34e625ef05ecfe5d2d6c7fb4ac9d26bdae44))


### Bug Fixes

* answer HEAD on the CI client download routes ([5b5085b](https://github.com/cyr-ius/security-review/commit/5b5085b4d30343a142080cc3ff9cda49937a1c2c))
* bound the memory and cores of OpenGrep scan_code fragments ([b7f71dc](https://github.com/cyr-ius/security-review/commit/b7f71dc25d0875082deaca8e7072e2066736975b))
* **ci:** retry scans refused as busy and explain 503 ([3ad852a](https://github.com/cyr-ius/security-review/commit/3ad852a4e9b62fb863f5423308195fa77fd62488))
* **deps:** keep TypeScript 6.0, the only version @angular/build 22.3 accepts ([aa71179](https://github.com/cyr-ius/security-review/commit/aa71179ce7bbbfae68f41d37bb27e62177b0183d))
* mettre à jour la version du feature node à 2.1.2 dans devcontainer ([18481c2](https://github.com/cyr-ius/security-review/commit/18481c2685d084c640db8cf8d48b0aef075538fe))
* ne limiter que les requêtes refusées sur les routes des moteurs de scan ([64ad03e](https://github.com/cyr-ius/security-review/commit/64ad03e183131959894c404a2eb315754e38beac))
* **rules:** make the Python log injection rule aware of the log format ([721e5a6](https://github.com/cyr-ius/security-review/commit/721e5a6a02e8bc89714b1415e9906aa393caf309))
* **web:** refresh the pending badges after a decision ([7c3e050](https://github.com/cyr-ius/security-review/commit/7c3e05027b58076ea610af7d1fbfab0168c4617e))

## [14.0.0](https://github.com/cyr-ius/security-review/compare/v13.2.0...v14.0.0) (2026-11-23)


### ⚠ BREAKING CHANGES

* le module Python s'appelle security_review (imports, python -m security_review...), le groupe d'entry points des connecteurs tiers devient security_review.connectors et les loggers security_review.*.

### Features

* auditer le changement des écosystèmes OSV ([aa7849a](https://github.com/cyr-ius/security-review/commit/aa7849a6d0f8e51a7f264b751f5c0a5d5470fcfa))


### Bug Fixes

* analyser le YAML des règles OpenGrep proposées ([0478b09](https://github.com/cyr-ius/security-review/commit/0478b09f12b5a34045c5a43c2c41a2e3834b13b1))
* invalider le ticket de scan avec son grant OAuth ([ba7b073](https://github.com/cyr-ius/security-review/commit/ba7b07313cccd0a527677dad1dfbc90492211930))
* refuser les caractères de contrôle dans les libellés de jeton et les identifiants de règles ([c90445e](https://github.com/cyr-ius/security-review/commit/c90445e2d28adfbe7af8ea072e0bb3027b0a28c6))
* refuser par défaut les permissions protégées dans les services d'accès ([f85eded](https://github.com/cyr-ius/security-review/commit/f85eded391f9110b5b47c8493a17d24a8020dd28))


### Documentation

* exclure les définitions de règles des scans complets ([3ce02c4](https://github.com/cyr-ius/security-review/commit/3ce02c441c716ce1c6248c4fcb2fd3f12205b163))
* fixer les délais de correction des avis sur les dépendances ([7da7bfe](https://github.com/cyr-ius/security-review/commit/7da7bfe172ec61e12da9eb9c4e0b5b153157fd93))


### Code Refactoring

* renommer le paquet security_review_mcp en security_review ([5ddb2bd](https://github.com/cyr-ius/security-review/commit/5ddb2bd48f5453455c1a7a7db57544261b892a95))

## [13.2.0](https://github.com/cyr-ius/security-review/compare/v13.1.0...v13.2.0) (2026-11-23)


### Features

* filtre author: dans les recherches ([3856fa1](https://github.com/cyr-ius/security-review/commit/3856fa1eb6e05dddd553a7cc33ff39ef4e95672b))
* filtre date: dans les recherches ([10cee49](https://github.com/cyr-ius/security-review/commit/10cee4901f18eb53acfc140298f519850dd32541))
* filtres project:, sev: et status: dans la recherche des listes ([83e8c20](https://github.com/cyr-ius/security-review/commit/83e8c20b67713f3e559661865253a325acd62cf8))


### Bug Fixes

* **mcp:** signaler la revue complète demandée dans la réponse de save_security_report ([dcf6119](https://github.com/cyr-ius/security-review/commit/dcf6119cd576594741cc2ea3f87dca0e7b9203c3))
* valeur de projet invalide dans la recherche ([a53a2cc](https://github.com/cyr-ius/security-review/commit/a53a2cc547649205fc6cc7430e52a3bf7f611599))

## [13.1.0](https://github.com/cyr-ius/security-review/compare/v13.0.0...v13.1.0) (2026-11-22)


### Features

* **mcp:** signaler à l'agent les findings ouverts à corriger ([8f40561](https://github.com/cyr-ius/security-review/commit/8f40561de81022ad4596690c566911ff07d804ee))
* numéros R/F et recherche par #identifiant ([a4b64a1](https://github.com/cyr-ius/security-review/commit/a4b64a13e810940b8ae3beb2f43e6cb83e781ca4))
* ouvrir un finding parmi les findings de son projet ([9001546](https://github.com/cyr-ius/security-review/commit/9001546c71baa7e779ab6abe294581c1151fe497))
* **projects:** demander une revue complète du code à l'agent MCP ([feb2301](https://github.com/cyr-ius/security-review/commit/feb2301e11c610dda69de88f39e7d16d8a9ee530))
* rechercher dans le contenu des normes ([57a06e9](https://github.com/cyr-ius/security-review/commit/57a06e960d8884e3c087f91592c6a9795cc8fb58))
* rechercher les findings par auteur en texte libre ([09229d7](https://github.com/cyr-ius/security-review/commit/09229d7fa5ebddcd81747a552bebec6b8d3ce835))
* **ui:** enregistrer la revue complète du code sans bouton ([008ebf9](https://github.com/cyr-ius/security-review/commit/008ebf9363d5759f494aed5a5e61f164db53ffe5))
* **ui:** suggérer les utilisateurs à ajouter comme membres d'un projet ([b41b6cb](https://github.com/cyr-ius/security-review/commit/b41b6cb8fc6571a127a45595a70d4a13ceaa53dc))


### Bug Fixes

* **ui:** aligner le bandeau Membres sur les autres cartes du projet ([a43e29a](https://github.com/cyr-ius/security-review/commit/a43e29a27df85b6583ffedcdc98d1942a708a65e))
* **ui:** enregistrer les listes des paramètres généraux sans bouton ([3625dbd](https://github.com/cyr-ius/security-review/commit/3625dbde46e1dbc5bd3896f21b5d1ad6d0182498))
* **ui:** fil d'Ariane des rapports d'un projet ([1021fc7](https://github.com/cyr-ius/security-review/commit/1021fc7f60d52a067df0296f39bb2738573583a0))
* **ui:** harmoniser les cartes des pages d'administration ([ef196b9](https://github.com/cyr-ius/security-review/commit/ef196b9c2062bbf96cff7d395b495cb03c846012))
* **ui:** harmoniser les en-têtes, cartes et textes de l'interface ([b10f805](https://github.com/cyr-ius/security-review/commit/b10f8050fe735a786c7c32f717df76526f574c3c))
* **ui:** ouvrir les infos non lues depuis le tableau des projets ([92a152f](https://github.com/cyr-ius/security-review/commit/92a152f9df064a0d5dbca9581b69374103a316ff))
* **ui:** remonter la carte Membres et réduire le badge de revue complète ([7b40fa4](https://github.com/cyr-ius/security-review/commit/7b40fa46033f8bb4f464f524cb669aba458f5860))
* **ui:** supprimer l'ascenseur horizontal de la page d'un projet ([cf7efb8](https://github.com/cyr-ius/security-review/commit/cf7efb8d1da5a2abda71d23fd7fb9033b6983ee0))

## [13.0.0](https://github.com/cyr-ius/security-review/compare/v12.7.0...v13.0.0) (2026-11-22)


### ⚠ BREAKING CHANGES

* open_findings_total, worst_open_severity et secreview_open_findings ne comptent plus les findings info ; GET /api/v1/findings?status=open ne les renvoie plus (status=unread) ; accepter un finding info est refusé (422 ou erreur de l'outil MCP).

### Features

* **reports:** couverture par fichiers d'une revue du code complet ([7f7d3c6](https://github.com/cyr-ius/security-review/commit/7f7d3c634fd63dc44fc14e088ce2385d59edb919))
* **reports:** fichiers d'un scan de dépendances dans le rapport ([fa1888e](https://github.com/cyr-ius/security-review/commit/fa1888e4d14786a49125da579196071f7517d3d9))
* **reports:** lier les rapports d'une revue du code complet ([c834fde](https://github.com/cyr-ius/security-review/commit/c834fdeef3cf1875ddd19f57e33a55f04e848dea))
* **reports:** liste des fichiers d'un scan de code dans le rapport ([0dc7504](https://github.com/cyr-ius/security-review/commit/0dc7504cdf2fd608bb8a5a11809643a3d8e1b541))
* **scan-engines:** régler le repli des moteurs dans l'interface ([3731512](https://github.com/cyr-ius/security-review/commit/373151217eb5c59054e84c66079ab5656f972547))
* traiter les findings info comme des observations (Lu / Non lu) ([42acfab](https://github.com/cyr-ius/security-review/commit/42acfab5b008176eaf0179d440a69dbe79c7f5a1))
* **ui:** alerter quand aucun moteur de scan n'est en ligne ([d442ad3](https://github.com/cyr-ius/security-review/commit/d442ad3afc6b685c6105452f363fdf580bb4bd77))
* **ui:** signaler les demandes de projet et le jeton qui les a faites ([5fb0d24](https://github.com/cyr-ius/security-review/commit/5fb0d24710f3fb0ee72501dd3e2937a82a0e0d0e))


### Bug Fixes

* **agents:** ajouter des détails sur le projet et l'utilisation du nom dans save_security_report ([0206aa3](https://github.com/cyr-ius/security-review/commit/0206aa33fd5fe8c5002692df157f0a558aa28988))
* **agents:** clarifier les instructions de revue et d'enregistrement des rapports ([6d82a1b](https://github.com/cyr-ius/security-review/commit/6d82a1bcdd21e90afc7e49c22cce343be1ca697a))
* **agents:** mettre à jour les instructions de revue de sécurité pour plus de clarté et de précision ([2cd7815](https://github.com/cyr-ius/security-review/commit/2cd7815ee34df89423a96fe5fc4eacf533767b63))
* **coverage:** reconnaître les pistes OpenGrep déclarées dans scan_rules ([17358dd](https://github.com/cyr-ius/security-review/commit/17358ddc265625957733dfdecd972c8ccb5b52f3))
* **triage:** une revue ne baisse plus la sévérité d'un finding signalé de nouveau ([5acaa46](https://github.com/cyr-ius/security-review/commit/5acaa469131cb2bb3b6f68d8d54f1e65f02e5773))


### Documentation

* **agents:** exclure tests/ du scan complet du dépôt ([96e5243](https://github.com/cyr-ius/security-review/commit/96e52438c820bc8db808a2219b7d5edf139b3345))

## [12.7.0](https://github.com/cyr-ius/security-review/compare/v12.6.0...v12.7.0) (2026-11-21)


### Features

* **ci:** annotate pull requests from scan-code ([0e2febf](https://github.com/cyr-ius/security-review/commit/0e2febfafbe2644eecd494736add23164215c019))
* **connectors:** add built-in GitHub and GitLab connectors ([0ce9560](https://github.com/cyr-ius/security-review/commit/0ce95600ff188a977ff0dd004e80b03206aecf96))
* **deps:** parse pnpm-lock.yaml lockfiles ([119c93e](https://github.com/cyr-ius/security-review/commit/119c93e54cd8ce97dae8564b530f930ab2664beb))
* **opengrep:** add argument injection, view injection, PHP/Ruby template injection and unsafe reflection taint rules ([edbd26d](https://github.com/cyr-ius/security-review/commit/edbd26d21ffffb7c5c0a9ca49aadd20e45775c63))
* **opengrep:** add Dockerfile, TypeScript and FastAPI rules ([4db362c](https://github.com/cyr-ius/security-review/commit/4db362ce7c7ec23ab64261a6774cfc543a8f2651))
* **opengrep:** add Host header poisoning and mail header injection rules ([8389f28](https://github.com/cyr-ius/security-review/commit/8389f28b9740331e9b9b146c6ca77c124d1b6c20))
* **opengrep:** add Kotlin taint rules for Spring, Ktor and Android ([2465101](https://github.com/cyr-ius/security-review/commit/246510196cb7e3113b9550b5392cc3be67390dbd))
* **opengrep:** add log injection, ReDoS, format string and header injection rules ([304ce6f](https://github.com/cyr-ius/security-review/commit/304ce6f19ae3300e60c45405799544d42864723e))
* **opengrep:** add mass assignment, Kotlin, PHP, Ruby, Dynamic LINQ and zip slip rules ([675d4ae](https://github.com/cyr-ius/security-review/commit/675d4ae44b1ca62c7d9ffaa14d56e74676eb18ef))
* **opengrep:** add NoSQL, LDAP, XPath, scripting and template taint rules ([300854a](https://github.com/cyr-ius/security-review/commit/300854ac137c6c41c052519a1ce17407f9def73c))
* **opengrep:** add PHP and Ruby taint rules ([fe00752](https://github.com/cyr-ius/security-review/commit/fe00752266986ffaf490a8f15d49e908ff8921b1))
* **opengrep:** follow request data from framework-bound parameters ([d3f6a12](https://github.com/cyr-ius/security-review/commit/d3f6a122e9b7f800c49d68d59248f21ed3464f20))
* **projects:** rename a project with everything that refers to it ([4ee7d8a](https://github.com/cyr-ius/security-review/commit/4ee7d8af1d12a5be244463806b7e2ea992337cd8))
* **prompts:** require the review report to be saved ([0aa8a03](https://github.com/cyr-ius/security-review/commit/0aa8a032ee8acd2940404d0ec0145d0d74e45e3c))
* **prompts:** tell the agent which findings to fix ([184bded](https://github.com/cyr-ius/security-review/commit/184bdedfd0cb851e0880ad1ba33c97e1585899eb))
* **rules:** add PHP, Ruby, Kotlin and Terraform rules and checklists ([6dc66d3](https://github.com/cyr-ius/security-review/commit/6dc66d3da33191005ca37e5eb2bcf452e34a05e5))
* **rules:** scan Android manifests and fix noisy rules found on real code ([ebb2461](https://github.com/cyr-ius/security-review/commit/ebb2461ddf674ed7be1c0ff1c8c8c89f62bde196))
* **scan:** report a weakness once when the rules and OpenGrep both find it ([b733d5d](https://github.com/cyr-ius/security-review/commit/b733d5dd3f786326f3665e485e48ab6669718aac))
* **triage:** warn before an accepted risk blocks the gate again ([28c8545](https://github.com/cyr-ius/security-review/commit/28c854546a827b87d8866d812ce7d54a48b3ffef))


### Bug Fixes

* **auth:** create the projects an OIDC mapping names ([16d6e7f](https://github.com/cyr-ius/security-review/commit/16d6e7ffe73cd38cfec72cd8c2f66e619a27cb41))
* **logging:** keep each log message on one line ([3cb4de4](https://github.com/cyr-ius/security-review/commit/3cb4de4b6b4054448acb4477a8cf2f2d316fb422))
* **opengrep:** follow request data through builders and collections ([19b99b4](https://github.com/cyr-ius/security-review/commit/19b99b4af83b61796c282549f2374e831341010e))
* **opengrep:** recognize the escapes that make request data safe for its sink ([ad99b16](https://github.com/cyr-ius/security-review/commit/ad99b16ab6bab592926f5045fda1991bf730a2de))
* **opengrep:** stop taking FastAPI dependency aliases for request models ([fa0c57c](https://github.com/cyr-ius/security-review/commit/fa0c57c52a14a00246ab8a218ab0af204892fbd8))
* **opengrep:** treat urlencode as a sanitizer of the Python open redirect rule ([d13b82e](https://github.com/cyr-ius/security-review/commit/d13b82e4f835f6a7f970cf87df675a7b7ca434c0))
* **server:** let the review prompt's fix severity take precedence over the tools ([a55e5c3](https://github.com/cyr-ius/security-review/commit/a55e5c3b95137dc7c69981cdb5f6ce16c4e93b48))


### Documentation

* **readme:** rewrite the README for first-time readers ([2547fdf](https://github.com/cyr-ius/security-review/commit/2547fdfe4d1ff1ed2ccd4d0d14f9d267e7323a24))

## [12.6.0](https://github.com/cyr-ius/security-review/compare/v12.5.0...v12.6.0) (2026-11-14)


### Features

* **web:** group the advisories of one vulnerable dependency on the Findings page ([f486303](https://github.com/cyr-ius/security-review/commit/f486303aaa5de434a43786026beb90ed8786c76b))
* **web:** move the delegation of code scans to the Activity page ([b805a26](https://github.com/cyr-ius/security-review/commit/b805a26adcf8e6718f4289311d8e73954f01a2ab))


### Bug Fixes

* pin security-review-ci to the server version in the codebase scan commands ([0bce66c](https://github.com/cyr-ius/security-review/commit/0bce66c19d70ed273cd83eb184468679d7a0eb74))
* **web:** shorten the help of the MCP clients page ([6831e71](https://github.com/cyr-ius/security-review/commit/6831e7181b8de19b95e8d3f214a7816b87b4458e))
* **web:** simplify the texts of the code scan delegation and scan engines ([89add5d](https://github.com/cyr-ius/security-review/commit/89add5d022e63fbb3e74be48f87e9025d8d67061))


### Documentation

* add the AGENTS.md file to Getting started, move commit hooks to Advanced ([9083bc8](https://github.com/cyr-ius/security-review/commit/9083bc88b84e08a3572e25e87edae618c95d4dff))
* add the scan engines to the services page ([6d14e43](https://github.com/cyr-ius/security-review/commit/6d14e43577224fc1519ca5dde46c656b347fc6cc))
* document security-review-scan-engine in the CLI and configuration references ([78dd18a](https://github.com/cyr-ius/security-review/commit/78dd18a3a8de09b25dfe4807f78559799a4cd5f7))
* keep the postgres extra when syncing the dev environment ([3720de0](https://github.com/cyr-ius/security-review/commit/3720de06c6c5bc8df7096edbdb71e89373b5e317))
* make the Kubernetes setup easier to follow ([d5242b1](https://github.com/cyr-ius/security-review/commit/d5242b1d8f1d6890be114e465b350230e5082769))
* move the prompts and tools page to Reference ([12e4c08](https://github.com/cyr-ius/security-review/commit/12e4c086b76bddffeec553914c9b28e68dd95a5b))
* organize the host configuration by host and connection mode ([1409c39](https://github.com/cyr-ius/security-review/commit/1409c396dea6ce5b7496aec8aaa2ad5310175db0))
* point to the scan engines and their examples ([830e9b8](https://github.com/cyr-ius/security-review/commit/830e9b88d3c765580c4b9a8bce318efeb38cb824))
* shorten the home page and add the AGENTS.md step ([ff22984](https://github.com/cyr-ius/security-review/commit/ff22984abd13e431ac50edaa8c2fbfc70e4dd853))
* show the two installations first on the services page ([d2f6067](https://github.com/cyr-ius/security-review/commit/d2f6067554f523fc34538964acdfe286b9c9cd07))
* simplify the local mode page ([533ca13](https://github.com/cyr-ius/security-review/commit/533ca135b1d626bcf2a0bc3511d79694f3c1ad48))

## [12.5.0](https://github.com/cyr-ius/security-review/compare/v12.4.0...v12.5.0) (2026-11-14)


### Features

* show the slots and files of the Controller server without scan engines ([fd88fa4](https://github.com/cyr-ius/security-review/commit/fd88fa40471acf1975eef78efa5dcaa17c9b2ea2))


### Bug Fixes

* **deps:** bump opentelemetry-api from 1.45.1 to 1.45.2 ([a518b2b](https://github.com/cyr-ius/security-review/commit/a518b2b84fa740e834d27c6a932f2d29fb4c13b2))
* let only an administrator give users.manage and settings.manage ([84751d3](https://github.com/cyr-ius/security-review/commit/84751d3b4b8be77ffa4b00240480075346460640))
* **web:** never reduce the animations of the activity diagram ([5d7d406](https://github.com/cyr-ius/security-review/commit/5d7d40692ff8789ed269d07b599ce0cce0265da4))

## [12.4.0](https://github.com/cyr-ius/security-review/compare/v12.3.0...v12.4.0) (2026-11-13)


### Features

* filter the findings to review by proposal and by report ([558f2f6](https://github.com/cyr-ius/security-review/commit/558f2f6899e9270edc139eec26d6ef274961b4eb))
* show every request of the agents by family in the activity diagram ([8182070](https://github.com/cyr-ius/security-review/commit/81820703bc773ee1e02e1cde40c817d7f9279e92))
* **web:** fold the members of a project ([4f80f3a](https://github.com/cyr-ius/security-review/commit/4f80f3a7b1877074782fcfe3877d445070ba883a))
* **web:** open the findings and reports from the counts of the projects ([0420fd9](https://github.com/cyr-ius/security-review/commit/0420fd94f15e97d49deaffcc60cf495591c9e3f5))
* **web:** show the most frequent CWEs of a project as a labeled pie ([3578cb7](https://github.com/cyr-ius/security-review/commit/3578cb74977c7cbb9f12c386c151cce039c6e736))


### Bug Fixes

* **deps:** title dependency findings with their advisory and group them by package in the web UI ([b8aa1f0](https://github.com/cyr-ius/security-review/commit/b8aa1f0b296ca39cc4dd8fbe5b53a01cee6bcff8))
* show the scan requests of an agent going through its MCP server to the Controller server ([f8d1157](https://github.com/cyr-ius/security-review/commit/f8d115746184a040ba5af2dad8a670cb7e5ad6f9))
* **web:** add a clear button to the search fields ([af70e7b](https://github.com/cyr-ius/security-review/commit/af70e7b4770827867790268fea31812c392f99d5))
* **web:** keep the action buttons of the projects table visible in French at 1280 px ([6090fa1](https://github.com/cyr-ius/security-review/commit/6090fa1c3a5c0638211cba2b94a5d8cf3fc877c3))
* **web:** keep the tooltips of the activity diagram across reloads ([e5835db](https://github.com/cyr-ius/security-review/commit/e5835db42fca56ae9cadcceae9f1a16e5e2bb21b))
* **web:** unfold a risk acceptance by clicking its row ([660b311](https://github.com/cyr-ius/security-review/commit/660b3119e6172ba189a37ea7032c6d0f38a31052))


### Documentation

* add screenshots of the web interface ([359af0f](https://github.com/cyr-ius/security-review/commit/359af0f19f68805812547fcc6c1921b9f5f18d6f))

## [12.3.0](https://github.com/cyr-ius/security-review/compare/v12.2.0...v12.3.0) (2026-11-13)


### Features

* show one circle per active agent in the activity diagram ([f246f0d](https://github.com/cyr-ius/security-review/commit/f246f0d69f343053a70035ab2b361f860898bd23))
* show one circle per active agent in the activity diagram ([0e2d61d](https://github.com/cyr-ius/security-review/commit/0e2d61dd13f872dfdbdda086c25ed8e32d311102))
* store the OpenGrep rules in the database ([51d9d8f](https://github.com/cyr-ius/security-review/commit/51d9d8f869b138edd3262983f69b31c42d74f0af))
* turn on the OSV download from the web interface ([caabcfe](https://github.com/cyr-ius/security-review/commit/caabcfe40a9fd0085f777b4fed697c0113e4da0c))
* **web:** merge the rules pages into tabs and refresh pages on return ([fd9f4a1](https://github.com/cyr-ius/security-review/commit/fd9f4a10e41f9aa9878e2fa587eecc6076d4a308))
* **web:** merge the users, roles and OIDC sign-in pages into tabs ([713d99e](https://github.com/cyr-ius/security-review/commit/713d99e6bbd23e57485b984851bcd215a32ca85c))
* **web:** rename the scan engines page to Activity and open the audit log from it ([0a22b48](https://github.com/cyr-ius/security-review/commit/0a22b480e442ce4c6bf1d4786b06aa5daa470dcb))
* **web:** show the duration of the server default validity of the tokens ([2caf163](https://github.com/cyr-ius/security-review/commit/2caf163a47953bad361497a585c74e8f76f6be5c))


### Bug Fixes

* compact the OIDC forms of the web interface ([f5b73a4](https://github.com/cyr-ius/security-review/commit/f5b73a466e3bc7f049d128f3f06ab124c43b6589))
* compact the OSV download settings of the web interface ([08b0fdd](https://github.com/cyr-ius/security-review/commit/08b0fdd4ed05220f4d47620fa37780e155469935))
* even out the circles and rings of the activity diagram ([605f782](https://github.com/cyr-ius/security-review/commit/605f78219181f0a68ad8a1b67d3e6329f3cf6cbe))
* give every form of the web interface the small size ([49f6842](https://github.com/cyr-ius/security-review/commit/49f6842fcbe6177b46925c246f7d54c941793dbb))
* give the scan engines their OpenGrep rules in the deployment examples ([719d432](https://github.com/cyr-ius/security-review/commit/719d4328444f0b9e90b4aab878c37b79eac260d2))
* give the token creation form of the Tokens page the small size ([862ee93](https://github.com/cyr-ius/security-review/commit/862ee9389a9273349a799cf6b51e430a92cb3b87))
* keep the heartbeats of the activity diagram under reduced motion ([01ea57b](https://github.com/cyr-ius/security-review/commit/01ea57b07ed519e142376920fd24fffde946d094))
* make the scan engines Compose example the complete deployment ([aa050ff](https://github.com/cyr-ius/security-review/commit/aa050ffebdfd6cb36483efe4775e7ac49dd52a51))
* point the OAuth suspension warning to the MCP clients page ([17a2cd6](https://github.com/cyr-ius/security-review/commit/17a2cd6ca0f8d71b55bcb8be49bd724842f1becc))
* refuse the delegated content scan while the delegation is off ([2cd4228](https://github.com/cyr-ius/security-review/commit/2cd422822bec95f2ad112d303b580b59c97b6aae))
* update launch.json to improve configuration names and add console titles ([c7994ae](https://github.com/cyr-ius/security-review/commit/c7994ae26550e72e97fb5b650271eee488343192))
* **web:** drop the enrollment help of the scan engines section ([7092d4a](https://github.com/cyr-ius/security-review/commit/7092d4a6e9197d99b0bd02718c79faf9f45dd027))
* **web:** drop the legend of the activity diagram, explained in the docs ([08d860f](https://github.com/cyr-ius/security-review/commit/08d860f62569687d2ac37738312bac45cd3c01ca))
* **web:** list Activity under General in the menu ([7fd7d71](https://github.com/cyr-ius/security-review/commit/7fd7d715e840d5654630f145a1cb6c1dca94e94d))
* **web:** show the robot icon on the MCP clients menu entry ([f6e32ed](https://github.com/cyr-ius/security-review/commit/f6e32ed693793d1b5cb3617edc7c0a622f7b1b5c))


### Documentation

* organize reference pages and proxy examples ([68e8343](https://github.com/cyr-ius/security-review/commit/68e8343d78fd3bdc4346745a2d9c9e3e5cebcdcd))

## [12.2.0](https://github.com/cyr-ius/security-review/compare/v12.1.0...v12.2.0) (2026-11-12)


### Features

* add the help link of the OpenGrep rules page and check every help link ([abc39fb](https://github.com/cyr-ius/security-review/commit/abc39fb0f5ee1f879517765651bd35e510a1bb2b))
* list the OpenGrep rules in a table with an editor dialog ([fc0d5a0](https://github.com/cyr-ius/security-review/commit/fc0d5a0c8fa89e6ae7ab41d4fdb159914908213c))
* move the MCP clients to a page of their own ([9b28da0](https://github.com/cyr-ius/security-review/commit/9b28da0dd9a68321bcc4d8a540d4e595ac90dbeb))
* move the OSV database to the Reference section of the menu ([36faec5](https://github.com/cyr-ius/security-review/commit/36faec519f891fcbd509800b732b0d6158acc938))
* shorten the page subtitles and align the header buttons ([fa6596b](https://github.com/cyr-ius/security-review/commit/fa6596b175ac87f75665edb769a7a6c25efda229))
* show the activity diagram without any scan engine ([2e89112](https://github.com/cyr-ius/security-review/commit/2e89112e6ef94770d10354fe4373acdbebc7b850))

## [12.1.0](https://github.com/cyr-ius/security-review/compare/v12.0.0...v12.1.0) (2026-11-12)


### Features

* add an activity diagram to the Scan engines page ([ce94798](https://github.com/cyr-ius/security-review/commit/ce94798b54cf6d830ca5b5cfdbba20159c38c000))
* add optional scan engines to take the code scans off the controller ([f88898f](https://github.com/cyr-ius/security-review/commit/f88898fe080439b659f5cb15d34dbf78c4e560a7))
* enroll the scan engines with the controller, without database access ([5cb65b5](https://github.com/cyr-ius/security-review/commit/5cb65b5b01a440c9db51b310352afbe8b1233ad8))
* give the MCP servers a yellow ring in the activity diagram ([90e882f](https://github.com/cyr-ius/security-review/commit/90e882fcf5f1d53e21b6c5934a7962bbf8d859f5))
* let a stopping scan engine leave the controller ([33097cb](https://github.com/cyr-ius/security-review/commit/33097cb849d07d2b291261edbb6f23ec572c57fd))
* review dependency files in security-review prompts ([44e8900](https://github.com/cyr-ius/security-review/commit/44e89003adfe571993632f8a5de6a8c15fdf3298))
* show the live activity of the scan engines and Controller server processes ([6cf69c5](https://github.com/cyr-ius/security-review/commit/6cf69c593b7d83f741e23c107c0b60380aab12c6))
* show the MCP servers in the activity diagram of the Scan engines page ([eb93bc9](https://github.com/cyr-ius/security-review/commit/eb93bc952499e4bd9685aa11892ec4ebe7984eea))
* show the MCP servers in the activity diagram of the Scan engines page ([b7b6d29](https://github.com/cyr-ius/security-review/commit/b7b6d29adce45e83d2a0fc6d772451d3d850200d))


### Bug Fixes

* close open findings of the security review ([09b7616](https://github.com/cyr-ius/security-review/commit/09b7616adfc740281708eeb4e51502504655fa5b))
* issue a scan ticket for the scans the agent asked for only ([d6f444d](https://github.com/cyr-ius/security-review/commit/d6f444df44a901b836505e466d6134285b2f6f24))

## [12.0.0](https://github.com/cyr-ius/security-review/compare/v11.4.0...v12.0.0) (2026-11-12)


### ⚠ BREAKING CHANGES

* `security-review-ci agent-review` no longer exists and exits with a usage error (2). Remove the agent-review hook from .pre-commit-config.yaml (and `post-commit` from default_install_hook_types), then run `prek uninstall -t post-commit`.

### Features

* let an agent scan the dependencies with the single-use ticket ([3197ce4](https://github.com/cyr-ius/security-review/commit/3197ce440e7c87f0e36de640fa0be80e82deaed7))
* let an agent scan the dependencies with the single-use ticket ([935cbe0](https://github.com/cyr-ius/security-review/commit/935cbe0dda5004fcc625a73536e30e79cbc24f8d))
* let an agent scan the whole repository with a single-use ticket ([0d83116](https://github.com/cyr-ius/security-review/commit/0d8311624f0a77297b5c883dbed344b01e219c0f))
* let an agent scan the whole repository with a single-use ticket ([e42cc15](https://github.com/cyr-ius/security-review/commit/e42cc15d9a90449773dd15101e4151bc6c7702b7))
* let the Controller server decide the scan_code delegation and the enrollment ([05b7aeb](https://github.com/cyr-ius/security-review/commit/05b7aeb7dbd33276a15aa94368bd06417eca3133))
* remove commented note about Prettier in pre-commit configuration ([b7e4038](https://github.com/cyr-ius/security-review/commit/b7e4038c9c47ac7fc5d20894f4b67615797583fd))
* remove the agent-review command of security-review-ci ([6ec2be9](https://github.com/cyr-ius/security-review/commit/6ec2be9d82e543e042fd8c42d163e062a07e42c2))


### Bug Fixes

* never read a file through a linked directory in scan-code ([9030e0d](https://github.com/cyr-ius/security-review/commit/9030e0dcbd10d5f5db525a6e4719fbe2a7a20249))


### Documentation

* base the estimated benchmark score on 394 triaged cases ([9e516d9](https://github.com/cyr-ius/security-review/commit/9e516d964175ed1c8f383d35f5ea4c8847e33654))
* publish the estimated benchmark score with the AI review ([3ef447d](https://github.com/cyr-ius/security-review/commit/3ef447d558b06a295ef9aececf6194a844221df0))

## [11.4.0](https://github.com/cyr-ius/security-review/compare/v11.3.0...v11.4.0) (2026-11-12)


### Features

* add 15 more default OpenGrep rules ([7f08e55](https://github.com/cyr-ius/security-review/commit/7f08e5512302adc09320bd7230e58caec19af978))
* add 17 default OpenGrep rules ([7c86d62](https://github.com/cyr-ius/security-review/commit/7c86d626f028c38c03bbbf4dbb3f55fc34ba7257))
* add 18 more default OpenGrep rules ([f660cd2](https://github.com/cyr-ius/security-review/commit/f660cd26498d360412174f9d8df86560116f7ad6))
* cover more Python sources and fix false positives of the default OpenGrep rules ([7556fea](https://github.com/cyr-ius/security-review/commit/7556fea63600bdb4f2b664a570e0c71114a78970))
* follow Python taint through containers and pathlib bases ([0a0614b](https://github.com/cyr-ius/security-review/commit/0a0614b190f3b1133d2dce2b84fb2580f30109a6))
* follow the taint across the functions of a file with OpenGrep ([bc1f819](https://github.com/cyr-ius/security-review/commit/bc1f819a6a6478f6973690f6032d3d70d16b1a3a))
* improve OWASP Benchmark detection of the default OpenGrep rules ([171ddab](https://github.com/cyr-ius/security-review/commit/171ddab3d9a61365d1e2e6e45a16e70d9511309b))
* raise the detection rate of the default OpenGrep rules ([850b43a](https://github.com/cyr-ius/security-review/commit/850b43ab41912ddef57e091fbe27746401241eb9))
* widen the Python taint sources and sinks of the default OpenGrep rules ([eef4724](https://github.com/cyr-ius/security-review/commit/eef472445a5522db4cf9103f0585529c19ba7156))


### Bug Fixes

* classify PY-007 as a weak hash and widen the Python weak hash and random rules ([94c0d5f](https://github.com/cyr-ius/security-review/commit/94c0d5f29eb78d1a18f2ed90595e87f768c073cf))
* reduce false positives of 15 default OpenGrep rules ([5a2e534](https://github.com/cyr-ius/security-review/commit/5a2e5346cd934a14545fd3466d7c0ca9aac4c367))


### Documentation

* publish the OWASP Benchmark results and describe the scan as a SAST ([d15d92e](https://github.com/cyr-ius/security-review/commit/d15d92effb30851440ffde32f2713749a9109de8))

## [11.3.0](https://github.com/cyr-ius/security-review/compare/v11.2.0...v11.3.0) (2026-11-09)


### Features

* decide_finding_status applies the developer's decision in local mode ([bb4a45a](https://github.com/cyr-ius/security-review/commit/bb4a45aa14f215c1734e80d19c85e5aab3096840))
* export_findings_report tool for a Markdown findings report ([9fd0977](https://github.com/cyr-ius/security-review/commit/9fd0977a1e0acdf3df1b440b649595ff5e1aee0c))


### Documentation

* OAuth and local-mode quick starts, uvx-first local mode page ([59ac1ec](https://github.com/cyr-ius/security-review/commit/59ac1ecd5c7b0c7f462a82084aeaa39e6ea01e38))

## [11.2.0](https://github.com/cyr-ius/security-review/compare/v11.1.0...v11.2.0) (2026-11-07)


### Features

* **findings:** search the findings by text on the findings pages ([858f4f5](https://github.com/cyr-ius/security-review/commit/858f4f5ec1d61d6c228062ee0f049769cacf9fca))
* **web:** drop the Reports entry from the sidebar ([3a98002](https://github.com/cyr-ius/security-review/commit/3a98002df54bbe66257865a025feee84c59dbf0e))
* **web:** global search in the top bar ([9b5fa13](https://github.com/cyr-ius/security-review/commit/9b5fa1315a459f7a0da388b779935709954229a1))
* **web:** move the Reports entry under Risk acceptances in the sidebar ([e3e2641](https://github.com/cyr-ius/security-review/commit/e3e264111e994428ec066b9073bd406b336ba63e))
* **web:** multiple-choice filters with search and select all everywhere ([8d6b307](https://github.com/cyr-ius/security-review/commit/8d6b30761c5229872f411f48ec3de35ec9c8a622))
* **web:** search projects, inside a report, with filters and live results ([65bb9cd](https://github.com/cyr-ius/security-review/commit/65bb9cdcdabc52f7ab461e6958d05f6d71d3dbdb))


### Bug Fixes

* **triage:** bulk decision no longer capped by the page size ([19d2c4f](https://github.com/cyr-ius/security-review/commit/19d2c4f6007d9798ed5a1d9d05586235c6f12dbc))
* **web:** clearer examples in the help of the top bar search ([be9c967](https://github.com/cyr-ius/security-review/commit/be9c9671ad0472c2a2c4da53d4ba48ba6cb0797c))
* **web:** one card per finding on the report page ([bc290a7](https://github.com/cyr-ius/security-review/commit/bc290a7afd0f84da4b1ca59fb58ede004fd9abf5))
* **web:** small search field on the findings page ([b92f3d6](https://github.com/cyr-ius/security-review/commit/b92f3d67f44e40a65ea65b66800ee52dc0d1edb1))

## [11.1.0](https://github.com/cyr-ius/security-review/compare/v11.0.0...v11.1.0) (2026-11-07)


### Features

* **advisories:** choose the downloaded OSV ecosystems in the web interface ([4ff73a7](https://github.com/cyr-ius/security-review/commit/4ff73a717576d7d75d237fbaa3128f4e8acd7990))
* **mcp:** delegate scan_code to the Controller server ([4de0c39](https://github.com/cyr-ius/security-review/commit/4de0c39fbc9ee6f81b7ddc2b43786e505765e475))
* **settings:** delegate scan_code to the Controller server address from the web interface ([fd0d4da](https://github.com/cyr-ius/security-review/commit/fd0d4da1ff9fcc89e3a49a664a61e2521b9bf79f))
* **triage:** record one decision on several findings at once ([a7f8a0d](https://github.com/cyr-ius/security-review/commit/a7f8a0dc534514c268ec94a440d9df4c033daef1))
* **web:** show the pending OpenGrep rule proposals in the menu ([3045248](https://github.com/cyr-ius/security-review/commit/3045248f27eef71cdb43f4fb55d7b0acf04e1a83))


### Bug Fixes

* **opengrep:** give the scan_code fragments their own scan slots ([8b98356](https://github.com/cyr-ius/security-review/commit/8b983560cc0c064d571143d7dabd715f98655cb7))
* **opengrep:** refuse a proposed rule that duplicates an existing one ([243823e](https://github.com/cyr-ius/security-review/commit/243823ef4e53a3811fd858542bcf480f14961b09))

## [11.0.0](https://github.com/cyr-ius/security-review/compare/v10.0.1...v11.0.0) (2026-11-01)


### ⚠ BREAKING CHANGES

* **rules:** scan_code no longer follows data flows, and the rule ids above are no longer reported; data flows are only followed by OpenGrep during a scan of the codebase.

### Features

* **docker:** choose the process with the controller or mcp command ([0581b48](https://github.com/cyr-ius/security-review/commit/0581b48dce1932e570f3b11058ae87c3fccca21f))
* **docker:** publish -opengrep and -stdio image variants ([c2a55a6](https://github.com/cyr-ius/security-review/commit/c2a55a6c71d2e13b8d03231d0f2d056d7713a2e5))
* **opengrep:** add a Rust taint rule from request extractors to SQL queries ([7f40765](https://github.com/cyr-ius/security-review/commit/7f407658a61c9a7cb32213f33c6fb3b03760f7bd))
* **opengrep:** add controller settings ([7b169ae](https://github.com/cyr-ius/security-review/commit/7b169ae9ee485964eaf77d06fefd385b17408131))
* **opengrep:** add navigation and localized labels ([114bee9](https://github.com/cyr-ius/security-review/commit/114bee99e836e08b7ddff1e9105a69c47abc47df))
* **opengrep:** add OpenGrep rules navigation and translations ([2d29c4a](https://github.com/cyr-ius/security-review/commit/2d29c4a5099bd1a2109b9fc6433ea06cdeb9083d))
* **opengrep:** add OpenGrep scan adapter ([bfa3743](https://github.com/cyr-ius/security-review/commit/bfa37432c688f8bb4e967df500ba2d79fe669c57))
* **opengrep:** add OpenGrep scan adapter ([7d61652](https://github.com/cyr-ius/security-review/commit/7d616529c3f049aaaa700c842e31015a73386b8a))
* **opengrep:** add secure YAML rule management API ([8c47439](https://github.com/cyr-ius/security-review/commit/8c474395470e41c5795c1434a797c1be59ac4383))
* **opengrep:** add secure YAML rule management API ([1c2a2a5](https://github.com/cyr-ius/security-review/commit/1c2a2a51d0151d215c42f5fadc2041f013cd8ec4))
* **opengrep:** add typed API client and Angular route ([1ee51e6](https://github.com/cyr-ius/security-review/commit/1ee51e6a70a7d742852b4bc97cdc8d3766cd8ab4))
* **opengrep:** add typed API client and route ([efb18c7](https://github.com/cyr-ius/security-review/commit/efb18c7fc788d24f3a0ad9c88547cce178e9e484))
* **opengrep:** add YAML rule editor to Angular UI ([43ada09](https://github.com/cyr-ius/security-review/commit/43ada09058b3777cedc8cb4ccef88cf4aa56c05a))
* **opengrep:** add YAML rule editor to Angular UI ([7a8c189](https://github.com/cyr-ius/security-review/commit/7a8c189f4412fe3d891335e75242d1f9394edbed))
* **opengrep:** bundle default OpenGrep rules with an install command ([7a358a4](https://github.com/cyr-ius/security-review/commit/7a358a45f927e514bc2bea5717cc5a3870db1656))
* **opengrep:** install the default rules at start-up while OpenGrep is enabled ([2fb8674](https://github.com/cyr-ius/security-review/commit/2fb8674f8df97429a24472e3fafb668c62553692))
* **opengrep:** integrate engine into codebase scans ([1d688dc](https://github.com/cyr-ius/security-review/commit/1d688dc1f294081190d3a7810908547ddad66e0c))
* **opengrep:** let review agents propose OpenGrep rules for human approval ([0e9330e](https://github.com/cyr-ius/security-review/commit/0e9330e8337d6b054e28da8271cf24bd19ea0943))
* **rules:** replace the Tree-sitter flow analyses with OpenGrep ([0a3ed61](https://github.com/cyr-ius/security-review/commit/0a3ed61805197b77ce5538c620ade324b5cfd859))


### Bug Fixes

* **ci:** lint file ([e15afad](https://github.com/cyr-ius/security-review/commit/e15afad822d270d3116acbd61b6337c7d5b45271))
* **devcontainer:** mount workspace at /workspaces/security-review ([33ff202](https://github.com/cyr-ius/security-review/commit/33ff2027e4e9d5f26ca491f54788ea24741e9cd6))
* **docker:** drop the -stdio image variant ([2486a4a](https://github.com/cyr-ius/security-review/commit/2486a4acb19c4a7affebb44c487b07182528e5ba))
* **docker:** ship only the extracted OpenGrep bundle ([d1cff3d](https://github.com/cyr-ius/security-review/commit/d1cff3d466dd6036888ce4a937643e0ed99f909d))
* **doc:** rename to security-review ([a407896](https://github.com/cyr-ius/security-review/commit/a4078960b4fc2f663e4012741822b00573c73e2b))
* **doc:** rename to security-review ([1bcff25](https://github.com/cyr-ius/security-review/commit/1bcff25c6fd664b5d24dadbe52440595ed99ed35))
* list the users who have every project among the members of a project ([145408e](https://github.com/cyr-ius/security-review/commit/145408e6a2db047d412c917c43f7405e19e9fc6e))
* name the product Security Review (short name secreview) ([94b61c3](https://github.com/cyr-ius/security-review/commit/94b61c301068665d56145c71fbb936dcbd470414))
* **opengrep:** bound concurrent scans and fix rule id ReDoS ([89048f4](https://github.com/cyr-ius/security-review/commit/89048f4f0f546ad0db848aad0581a7b86476fd3a))
* **opengrep:** normalize relative result paths ([9f77b45](https://github.com/cyr-ius/security-review/commit/9f77b45cc24d9ff9d23599abf5ef6040c41a8e7f))
* **opengrep:** resolve configured rules directory ([427d27e](https://github.com/cyr-ius/security-review/commit/427d27e4707d4d3d023eced1da6b7fc5b00ee244))
* **opengrep:** type UI notices and complete translations ([9cb1930](https://github.com/cyr-ius/security-review/commit/9cb1930324af2785892f2f8eb5bf5fa3e4ef7583))
* **opengrep:** use UTC timestamp consistently ([e76b3b8](https://github.com/cyr-ius/security-review/commit/e76b3b8d5b95ca2b3707a4b0bf264d8d3ea4caf1))
* report a dependency issue once across a dependency review and a dependency scan ([7cb6288](https://github.com/cyr-ius/security-review/commit/7cb628856f3fe6d5108cf0061303e8f7bed1b9ec))


### Documentation

* **opengrep:** add engine page to documentation navigation ([0ded507](https://github.com/cyr-ius/security-review/commit/0ded5074c2ce60356da9a327f58f7810e6a47403))
* **opengrep:** add French engine documentation ([23e855b](https://github.com/cyr-ius/security-review/commit/23e855b4ae2b297180188dc829fba71057980905))
* **opengrep:** document optional static analysis engine ([3b7a99c](https://github.com/cyr-ius/security-review/commit/3b7a99c0ace3496c792f076be3940e46f6bd596f))
* **opengrep:** document web rule management ([d360f86](https://github.com/cyr-ius/security-review/commit/d360f8654e3d4353df6361d8e0a25ee68ad148b7))
* present Security Review as the MCP server for AI-assisted security code review ([c2840cb](https://github.com/cyr-ius/security-review/commit/c2840cb34f78c7ccae4bb9e2b78151f170fcd3bf))

## [10.0.1](https://github.com/cyr-ius/security-review/compare/v10.0.0...v10.0.1) (2026-10-30)


### Bug Fixes

* bind OAuth grants to the MCP endpoint they were issued for ([05bf6e4](https://github.com/cyr-ius/security-review/commit/05bf6e42b2d7e735c58fa58678733299c7171cae))
* count the projects of an automatic join once added, the user locked ([c83476f](https://github.com/cyr-ius/security-review/commit/c83476f97db864cf5b96842a2ec023f41a67df3a))
* limit and gate the project creations of tokens that reach every project ([5e83281](https://github.com/cyr-ius/security-review/commit/5e83281139fb1d3a88d17f3021a9edf9b0547824))
* refuse a replacement of project members or OIDC mappings from a stale page ([805be4b](https://github.com/cyr-ius/security-review/commit/805be4b499d71688e9ef33cdb546d229ca985c11))
* require users.manage to block or allow the autojoin of a project ([d0112b4](https://github.com/cyr-ius/security-review/commit/d0112b40a423875ba10ae59ecb0b79f3e3946bd8))


### Documentation

* fix the findings left in the docs, docstrings and launch configuration ([8eb6a7c](https://github.com/cyr-ius/security-review/commit/8eb6a7cf58a351cbc8b8408602cdd8aa54729be6))

## [10.0.0](https://github.com/cyr-ius/security-review/compare/v9.0.0...v10.0.0) (2026-10-30)


### ⚠ BREAKING CHANGES

* an account that only holds reports.read can no longer save reports or propose a status through its agent. Revision 0040 adds reports.write wherever reports.read is held, so existing agents keep working; remove it from the accounts that should only read.
* roles no longer accept reports.read or findings.triage; the reader role is removed; the user, project member, token and OIDC mapping APIs take per-project permissions.
* the groups are removed: the /groups routes, the group_ids fields of the users (replaced by role_ids and projects), the `group` command (replaced by `role`), `user set-groups` (replaced by `user set-access` with --role and --project) and SECREVIEW_OIDC_DEFAULT_GROUP.

### Features

* add rules.read and standards.read permissions ([76f9ecc](https://github.com/cyr-ius/security-review/commit/76f9ecc412ac7ec9d2bf7dabcdcb7c78a320a597))
* add the per-project reports.write permission ([e2473c2](https://github.com/cyr-ius/security-review/commit/e2473c271c2f6a26350d483a02f073a7c0ba41c1))
* give each user roles and projects, the per-project permissions of its roles on its projects ([e1f316f](https://github.com/cyr-ius/security-review/commit/e1f316f73431212e7f07e86c2b86523d2f0843cd))
* give roles to the users on every project or on projects, without groups ([3395bc8](https://github.com/cyr-ius/security-review/commit/3395bc89bf68c62dcf8ae99fd76ee0034913fb9c))
* keep the roles for the site permissions and give per-project permissions on each project ([7bad8fd](https://github.com/cyr-ius/security-review/commit/7bad8fdc4dd55e04334b49e8ae38a063f8203a4e))
* suspend the OAuth grants when the login is turned off, and revoke them all on demand ([68a0d4a](https://github.com/cyr-ius/security-review/commit/68a0d4a01b7ce872d76e2ac23d95e2ebcc133134))
* suspend the OAuth login instead of refusing to start without the MCP endpoint URL ([04652a4](https://github.com/cyr-ius/security-review/commit/04652a42c7c83e79f40a404ef9ce0a6d1011d64d))
* **ui:** choose the allowed projects of a token in a drop-down list ([eda687f](https://github.com/cyr-ius/security-review/commit/eda687f7011d666cd70a59e66c033f7d9340965f))
* **ui:** choose the roles and the projects of a user in drop-down lists ([a920b92](https://github.com/cyr-ius/security-review/commit/a920b926aedafa8389bfa224520826ae5c20ba85))
* **ui:** edit the roles of the users on every project and on projects, and the OIDC mappings ([2ced2eb](https://github.com/cyr-ius/security-review/commit/2ced2eb9ee88e615dfbaed6a49a3d7e845811f25))
* **ui:** show the members of a project and their permissions in a modal from its row ([a8f4e49](https://github.com/cyr-ius/security-review/commit/a8f4e49171db0f3c6654fd53b9ce1d8bc6facb26))
* **ui:** warn about the permissions of a role that do not apply on a project ([7ddd8c5](https://github.com/cyr-ius/security-review/commit/7ddd8c542e115c28eed0b6043f0f9426355458c0))


### Bug Fixes

* **ui:** keep the menu of the multiple choice above its scrolling container ([9d1acc2](https://github.com/cyr-ius/security-review/commit/9d1acc259f36e4e55a11400016a7e2b4fa0e398b))


### Documentation

* describe the roles of the users on every project or per project and the OIDC mappings ([9e30c01](https://github.com/cyr-ius/security-review/commit/9e30c013c15ab4b66887afb003706c01d7fd65c9))
* Update index.fr.md ([ea8c4f4](https://github.com/cyr-ius/security-review/commit/ea8c4f4a2cc43c3fb842c8a8e894b9520ac179ab))
* Update index.fr.md ([84a6afb](https://github.com/cyr-ius/security-review/commit/84a6afbd8629d7995d27fa433125206ff059efc3))

## [9.0.0](https://github.com/cyr-ius/security-review/compare/v8.1.2...v9.0.0) (2026-10-29)


### ⚠ BREAKING CHANGES

* the mcp_tokens.create permission and the mcp-user role are removed; use SECREVIEW_PERSONAL_TOKENS_ENABLED instead.

### Features

* add --version to security-review-mcp, security-review-controller and security-review-ci ([294d4f3](https://github.com/cyr-ius/security-review/commit/294d4f3455204023f633279e12136df4c18c57bd))
* add the projects.autojoin permission and block it per project ([5436ce5](https://github.com/cyr-ius/security-review/commit/5436ce50a79524a17478645bae180ec5d25fde27))
* **config:** read the public URL of the Controller server from SECREVIEW_PUBLIC_URL ([a321da8](https://github.com/cyr-ius/security-review/commit/a321da8a4b9d9c05b8d123909a108b19d11da87d))
* filter findings, risk acceptances and reports on several values ([46f3294](https://github.com/cyr-ius/security-review/commit/46f3294ed49ba5eae315f7eee7457b7dccef3e4b))
* log the version when the MCP and Controller servers start ([d96fea7](https://github.com/cyr-ius/security-review/commit/d96fea7eea52aeedff227db9bbc423daefcc337e))
* replace the mcp_tokens.create permission with SECREVIEW_PERSONAL_TOKENS_ENABLED ([dde2cac](https://github.com/cyr-ius/security-review/commit/dde2cacb37db9c7df27b581594247539ba8d9da1))
* **ui:** add a Review section to the sidebar with findings and risk acceptances ([ab4bce1](https://github.com/cyr-ius/security-review/commit/ab4bce13c9d12c99a3dcebc3105cf1ed41a4c59c))
* **ui:** retry automatically on the Backend unavailable page ([316c6ed](https://github.com/cyr-ius/security-review/commit/316c6ed999aadbc1efaa6fa2a4eb2349e7e534ae))
* **ui:** show the MCP endpoint field in the OAuth settings list ([92ab5ba](https://github.com/cyr-ius/security-review/commit/92ab5ba2b9c1238e3f8f9189a2f80699036b4e18))


### Bug Fixes

* create the project group when a token reaching every project requests a project ([07523ea](https://github.com/cyr-ius/security-review/commit/07523ea4541e90bf78db406b4cdc9599debd1d57))


### Documentation

* align the English usage pages and fix the French ones ([98e7e32](https://github.com/cyr-ius/security-review/commit/98e7e3223b7cf919c873d151ec8e24284b8d798a))
* call the views of the web interface pages instead of screens ([ec2c12c](https://github.com/cyr-ius/security-review/commit/ec2c12c436c58e2f5b993e85cb349fcf31fb694d))
* document the MCP prompts, tools and resources and split the two codebase analysis modes ([9399b04](https://github.com/cyr-ius/security-review/commit/9399b040c4da9868135bd35851ddcde40829c4f5))
* show the project logo in the documentation header ([316348e](https://github.com/cyr-ius/security-review/commit/316348e4b475e89782962d2e128adb0899e44e61))
* Update index.fr.md ([2f0fb4a](https://github.com/cyr-ius/security-review/commit/2f0fb4abe858b6c44df54b145d4b05b35e2b5426))
* Update projects.fr.md ([99da6ff](https://github.com/cyr-ius/security-review/commit/99da6ff9c6d89f7f73e4e6797430b1076bce131d))
* Update triage.fr.md ([5076551](https://github.com/cyr-ius/security-review/commit/5076551ae99c3a339370400edd95c1707680e9d1))

## [8.1.2](https://github.com/cyr-ius/security-review/compare/v8.1.1...v8.1.2) (2026-10-28)


### Bug Fixes

* **ci:** merge master back into dev after each release ([5aa749e](https://github.com/cyr-ius/security-review/commit/5aa749e46217f4bf5666c171cd4bfdffd713d339))
* **ci:** publish the GitHub release at the end of the publication ([c7b5501](https://github.com/cyr-ius/security-review/commit/c7b5501b8ee70f0e75942363ae599238b95f3f6b))
* **ci:** publish the GitHub release last and sync dev after a release ([ec5fd6b](https://github.com/cyr-ius/security-review/commit/ec5fd6b26191fad8afe270f40f4c92eae728160b))

## [8.1.1](https://github.com/cyr-ius/security-review/compare/v8.1.0...v8.1.1) (2026-10-28)


### Bug Fixes

* **ci:** make Release Please releases buildable and published ([3b0d626](https://github.com/cyr-ius/security-review/commit/3b0d626531217e40b3178c39aaf9ad5f0fbea340))
* **ci:** start the publication when Release Please creates a release ([83268cc](https://github.com/cyr-ius/security-review/commit/83268cc16e2a65f869028983a4694d2aecf04839))


### Documentation

* **agents:** describe the releases made by Release Please ([44fc4b4](https://github.com/cyr-ius/security-review/commit/44fc4b473ea9939c4500dbd5d8cb13caf0c8c637))

## [8.1.0](https://github.com/cyr-ius/security-review/compare/v8.0.0...v8.1.0) (2026-10-28)


### Features

* **mcp:** add the --database-url option to local and serve ([af2ca0c](https://github.com/cyr-ius/security-review/commit/af2ca0c3d14e5fc4e87edf8b6ef804c8fbbd2b77))


### Bug Fixes

* **ci:** Rename flow to Release Please ([48abd16](https://github.com/cyr-ius/security-review/commit/48abd16240670c101a0d24390a9b9d216f1e56f7))
* **code:** remove db upgrade call ([b0a87d5](https://github.com/cyr-ius/security-review/commit/b0a87d586c4fe2fc8f51028e1a476c17ba67640f))
* **i18n:** update message for group name ([559b21c](https://github.com/cyr-ius/security-review/commit/559b21cb66e43184c53e475583dd8829c1d7c634))
* **i18n:** update message for proxyHelp ([27fad21](https://github.com/cyr-ius/security-review/commit/27fad2108650996c3e9c321fd7cf77436869316f))
* **oauth:** drop refused redirect URIs instead of refusing the client ([a2cf9ff](https://github.com/cyr-ius/security-review/commit/a2cf9ffe98f3168b7a902f2fe97e8a1383233752))
* **vscode:** add fictive secret key ([7521804](https://github.com/cyr-ius/security-review/commit/75218049cc88cd4819654ef7551a965a22a85575))


### Documentation

* fix the links to the removed internal CA section ([8eee501](https://github.com/cyr-ius/security-review/commit/8eee501d913163c349e8a1570a632b0084429a97))
* rework the SQLite or PostgreSQL section of the database page ([bb2f2f4](https://github.com/cyr-ius/security-review/commit/bb2f2f4bd6879f3a933267c2656abf45c0e5ca5b))
* update documentations ([bc6b073](https://github.com/cyr-ius/security-review/commit/bc6b073ef17372c354c878129a13347dd94f1103))
* Update tls.fr.md ([951845b](https://github.com/cyr-ius/security-review/commit/951845b03016cbbf91bc733af84f8c363f4e8481))
* Update tls.md ([c55b0af](https://github.com/cyr-ius/security-review/commit/c55b0af7867394bf5fd8006d8fe42ba96f223418))
