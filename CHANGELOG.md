# Changelog

## [0.21.22](https://github.com/pontivehq/pontive-python/compare/v0.21.21...v0.21.22) (2026-12-28)


### Bug Fixes

* **management:** regenerate from management-api v1.180.36, a plan change's preview ([3ab0138](https://github.com/pontivehq/pontive-python/commit/3ab01388094372b1bcd3640e2807545b3e200b11))
* **management:** regenerate from management-api, a product priced as a share of an amount ([8c9b9bf](https://github.com/pontivehq/pontive-python/commit/8c9b9bf307d7b22b4f3ef4ac3ee64cb22aef8c69))


### Documentation

* regenerate from management-api@5ab47470 ([2654fc5](https://github.com/pontivehq/pontive-python/commit/2654fc505f13fa65d9c8358b462fcde323383e79))
* regenerate from the renamed API documents ([3a31e9a](https://github.com/pontivehq/pontive-python/commit/3a31e9af0bb24b408b9cf628f0210ad8a5d6a55a))

## [0.21.21](https://github.com/pontivehq/pontive-python/compare/v0.21.20...v0.21.21) (2026-12-19)


### Features

* **server_auth:** embedded sign-in in server mode, as @pontive/server does it ([0c10c49](https://github.com/pontivehq/pontive-python/commit/0c10c4984fd28106712447b1d391bba65fc3cc09))
* **server_auth:** ProviderProps.to_dict(), and the examples sign in on their own pages ([b422204](https://github.com/pontivehq/pontive-python/commit/b422204becf45dd0c09e52c7629fcdf6f1ca2477))

## [0.21.20](https://github.com/pontivehq/pontive-python/compare/v0.21.19...v0.21.20) (2026-12-19)


### Bug Fixes

* **management:** regenerate from management-api v1.180.25, a connection's clients, a grant's connections and the connection approval action ([4c063e1](https://github.com/pontivehq/pontive-python/commit/4c063e1aee77589c4d8355e3c26cff23e66c2b77))

## [0.21.19](https://github.com/pontivehq/pontive-python/compare/v0.21.18...v0.21.19) (2026-12-19)


### Features

* **provider-tokens:** ProviderTokens releases a user's provider token to an agent or an API's backend ([638c2f4](https://github.com/pontivehq/pontive-python/commit/638c2f47670b0c0d7b466b19e19f3e46ac7ae967))

## [0.21.18](https://github.com/pontivehq/pontive-python/compare/v0.21.17...v0.21.18) (2026-12-19)


### Bug Fixes

* **management:** regenerate from management-api 585a479, an app's connections and a user's connected accounts ([93d8887](https://github.com/pontivehq/pontive-python/commit/93d88873af300ff8e0804d4463b71ebd1ef79d64))

## [0.21.17](https://github.com/pontivehq/pontive-python/compare/v0.21.16...v0.21.17) (2026-12-19)


### Bug Fixes

* **server_auth:** the login route forwards invite_token to /authorize ([cafe4d7](https://github.com/pontivehq/pontive-python/commit/cafe4d771a4e732686c13176c9387ac0f635a68d))


### Documentation

* describe browser mode without app modes ([2cd3910](https://github.com/pontivehq/pontive-python/commit/2cd3910d69aee6fecf1cbf6327f2e7378e4c5638))

## [0.21.16](https://github.com/pontivehq/pontive-python/compare/v0.21.15...v0.21.16) (2026-12-19)


### Features

* **resource-filter:** to_sqlalchemy and to_django apply a resource filter in the ORM's own query ([96ae394](https://github.com/pontivehq/pontive-python/commit/96ae39405cf5ad9cedb9278143aea2dec59b61e1))


### Bug Fixes

* regenerate from management-api bf64181 and platform-management-api dab8e22 ([4f8661c](https://github.com/pontivehq/pontive-python/commit/4f8661cf2a8a6d4e89f7361964b314e8e2ccdeeb))


### Documentation

* regenerated from management-api 429846d, the template preview request names its route ([540d6d1](https://github.com/pontivehq/pontive-python/commit/540d6d147b492360d2775dcd631f960928fa01eb))

## [0.21.15](https://github.com/pontivehq/pontive-python/compare/v0.21.14...v0.21.15) (2026-12-19)


### Features

* **management:** client.authz.filter() and ResourceFilter, a resource filter as SQL for Postgres, MySQL and SQLite ([cff470e](https://github.com/pontivehq/pontive-python/commit/cff470e6011ab9b58951fefe311d84cb199a13a7))

## [0.21.14](https://github.com/pontivehq/pontive-python/compare/v0.21.13...v0.21.14) (2026-12-19)


### Bug Fixes

* **management:** regenerate from management-api ef116f5 and platform-management-api v1.69.9, a third-party client is a connected app ([f0eacbc](https://github.com/pontivehq/pontive-python/commit/f0eacbce884768e4d4811ffbb8663517babeda27))
* **server_auth:** a failed hosted sign-in lands on the SDK's error page, not a /login the app doesn't have ([5eb2d01](https://github.com/pontivehq/pontive-python/commit/5eb2d01d0ecdd5f92e98b57e3271f1855ff24bb6))

## [0.21.13](https://github.com/pontivehq/pontive-python/compare/v0.21.12...v0.21.13) (2026-12-19)


### Bug Fixes

* **server_auth:** server mode signs in with the scopes a new app allows, without offline_access ([acbdf73](https://github.com/pontivehq/pontive-python/commit/acbdf73e162bc6caa5dea6e7a17bb24a10ba7871))

## [0.21.12](https://github.com/pontivehq/pontive-python/compare/v0.21.11...v0.21.12) (2026-12-19)


### Bug Fixes

* never answer an error's own text; caller-fixable calls are invalid_request ([38f8067](https://github.com/pontivehq/pontive-python/commit/38f80670192cde0bdfe39ee0050cba8ac47009cd))

## [0.21.11](https://github.com/pontivehq/pontive-python/compare/v0.21.10...v0.21.11) (2026-12-19)


### Features

* client.transactions, POST /v1/transactions/authorize (pontive-spec 56 D2, amended 2026-12-19) ([2e56be4](https://github.com/pontivehq/pontive-python/commit/2e56be483053d68614a33713ebdee67028e069f3))

## [0.21.10](https://github.com/pontivehq/pontive-python/compare/v0.21.9...v0.21.10) (2026-12-18)


### Bug Fixes

* **server-auth:** sign in for an API of the app's own, so the session's access token calls it ([14ee4b0](https://github.com/pontivehq/pontive-python/commit/14ee4b0f60ba79c788f0b9b1f3591134de25a6b7))

## [0.21.9](https://github.com/pontivehq/pontive-python/compare/v0.21.8...v0.21.9) (2026-12-18)


### Bug Fixes

* sign-out lands on the home page, Django's request.user, and one signed-out rule ([d2aba25](https://github.com/pontivehq/pontive-python/commit/d2aba25a7cf54df61e28ebbeee517360aa0d811e))

## [0.21.8](https://github.com/pontivehq/pontive-python/compare/v0.21.7...v0.21.8) (2026-12-18)


### Bug Fixes

* **platform:** regenerate from platform-management-api 96d5a47, a workspace has no slug ([bf39b74](https://github.com/pontivehq/pontive-python/commit/bf39b74050fb936012fbf9b443d9395a98f71e74))

## [0.21.7](https://github.com/pontivehq/pontive-python/compare/v0.21.6...v0.21.7) (2026-12-17)


### Bug Fixes

* **platform:** regenerate from management-api v1.180.8 and platform-management-api v1.69.1, the instance's powered_by_badge ([bb49ce0](https://github.com/pontivehq/pontive-python/commit/bb49ce05a58b76d178d1baf20e9be364d8c22ebf))

## [0.21.6](https://github.com/pontivehq/pontive-python/compare/v0.21.5...v0.21.6) (2026-12-17)


### Bug Fixes

* **decisions:** a paid MCP tool's session fallback transaction id hashes the session id ([2b2502f](https://github.com/pontivehq/pontive-python/commit/2b2502f0872a388ce94bb1046a4ff09fb2fd81a6))

## [0.21.5](https://github.com/pontivehq/pontive-python/compare/v0.21.4...v0.21.5) (2026-12-17)


### Bug Fixes

* **decisions:** every decision sends its call_digest and audience, answers the replay refusals, and reads a paid tool's idempotency_key ([406bba1](https://github.com/pontivehq/pontive-python/commit/406bba103d76583ca11d719a177e2b1bacb15a1d))
* **management:** the management client from management-api 25cb80d, and the two replay codes ([5226217](https://github.com/pontivehq/pontive-python/commit/5226217ba9e50e6ea7e5198a7cc62bbe3bdde68e))
* **resource-server:** a check by token names the API the token was verified for ([8876627](https://github.com/pontivehq/pontive-python/commit/887662753f49716c81e298eb2808a2a5a242b04e))
* **resource-server:** the tool gate reads the MCP body as received and refuses one read two ways ([e926470](https://github.com/pontivehq/pontive-python/commit/e926470742578fe52861312a41d08a5b1007e9e3))


### Documentation

* the README opens with the repository's banner, the image its social preview shows ([31716c6](https://github.com/pontivehq/pontive-python/commit/31716c60455345f9971062285f52822315d0964f))

## [0.21.4](https://github.com/pontivehq/pontive-python/compare/v0.21.3...v0.21.4) (2026-12-17)


### Bug Fixes

* a request's required key is Required, a catalog template reference's key among them, from management-api v1.180.4 ([186bcfd](https://github.com/pontivehq/pontive-python/commit/186bcfda36e860c30cc564c8a0d034688bfdc8aa))

## [0.21.3](https://github.com/pontivehq/pontive-python/compare/v0.21.2...v0.21.3) (2026-12-17)


### Bug Fixes

* EffectiveAtBeforeRatesError, and the README imports a catalog template by reference ([6c01b51](https://github.com/pontivehq/pontive-python/commit/6c01b5186f741391a144d50d19b82ad79c6eae91))
* the management client from management-api v1.180.3, a catalog template imported by reference ([698e23a](https://github.com/pontivehq/pontive-python/commit/698e23a456792d1c20e41eefd6c369ee306e327e))

## [0.21.2](https://github.com/pontivehq/pontive-python/compare/v0.21.1...v0.21.2) (2026-12-17)


### Bug Fixes

* the management client from management-api v1.180.1, whose sign-up fields are login_ids ([2b4c3d9](https://github.com/pontivehq/pontive-python/commit/2b4c3d9b4f2e9e1fc5d7707a4575db53dac1db03))

## [0.21.1](https://github.com/pontivehq/pontive-python/compare/v0.21.0...v0.21.1) (2026-12-16)


### Bug Fixes

* **fastapi:** a held route that reports no usage is settled at its held lines, or released when it failed ([e9e01fd](https://github.com/pontivehq/pontive-python/commit/e9e01fd65067bf70825a986a327caeb0ebf4ba72))
* **mcp:** a held tool that reports no usage is settled at its held lines when it returns ([dee7830](https://github.com/pontivehq/pontive-python/commit/dee78307cfc80fcad722010932f95fdafceec4c2))

## [0.21.0](https://github.com/pontivehq/pontive-python/compare/v0.20.0...v0.21.0) (2026-12-16)


### Features

* an install past an installed-agent limit names the limit, and helpers for the agents quantity mode and catalog templates ([d03ef30](https://github.com/pontivehq/pontive-python/commit/d03ef30b73d99d42273436daeee4e14b10ee28e2))
* **decisions:** a call that ran while billing did not answer is recorded by billing's record-only consume ([970b594](https://github.com/pontivehq/pontive-python/commit/970b5941377836ac7d99e49e566f53c4c43dd575))
* the agents mode, installed-agent limits and catalog templates, regenerated from pontive-sdk-gen 8c33e63 ([7542ab3](https://github.com/pontivehq/pontive-python/commit/7542ab3669d9c72ec7a6781a6f0d7b2b6d961c77))


### Bug Fixes

* **decisions:** a late write releases the hold a lost answer left, once every line is recorded ([a7206f4](https://github.com/pontivehq/pontive-python/commit/a7206f494132e4c1c07f01bbf9169e7b4c983e05))

## [0.20.0](https://github.com/pontivehq/pontive-python/compare/v0.19.0...v0.20.0) (2026-12-16)


### Features

* **ai:** hold and settle LLM calls as pontkit's metered fetch does ([ce3dcfb](https://github.com/pontivehq/pontive-python/commit/ce3dcfb335aae8cd494c2ea65da10e7ac077f075))
* **ai:** meter LLM calls made through the anthropic and openai SDKs ([1515a5a](https://github.com/pontivehq/pontive-python/commit/1515a5a68ab3b7bca11acdc08d85ed834e02126e))
* **ai:** read the four LLM wire formats and their usage ([3fb99c9](https://github.com/pontivehq/pontive-python/commit/3fb99c9d473a063be8fa2fe191ccc496f6e9ce53))


### Bug Fixes

* **ai:** join a key prefix as billing does, and mark each call once for llm_calls ([aad6f5c](https://github.com/pontivehq/pontive-python/commit/aad6f5c46a583913ff9e4849dd81f36fc680e4f5))


### Documentation

* **readme:** metered LLM calls with pontive.ai ([a76b633](https://github.com/pontivehq/pontive-python/commit/a76b633dec3b1ba1e9bde76318a3c15070a1fb77))

## [0.19.0](https://github.com/pontivehq/pontive-python/compare/v0.18.0...v0.19.0) (2026-12-16)


### Features

* an authorization check tests its scopes before it asks anything ([fa22c26](https://github.com/pontivehq/pontive-python/commit/fa22c2614b6032af8242af1e39301b81a65ed5ee))
* client.decisions.require_and_consume and require_and_hold decide a paid call in one request ([8af6891](https://github.com/pontivehq/pontive-python/commit/8af68918938dbb02b8a1a180f5bf3b9b851af5a9))
* FastAPI dependencies and an MCP per-tool map for paid calls ([b50aa2e](https://github.com/pontivehq/pontive-python/commit/b50aa2e860824cdaf5b701e80dc769f5c13d1c0c))
* paid calls answer as the shared decision vectors say ([7fb7645](https://github.com/pontivehq/pontive-python/commit/7fb764508cab984d8a4427cd8d728587e47b64d3))

## [0.18.0](https://github.com/pontivehq/pontive-python/compare/v0.17.1...v0.18.0) (2026-12-16)


### Features

* an API's backend service account, and an app update merges each config section, regenerated from pontive-sdk-gen 140c438 ([e7a170e](https://github.com/pontivehq/pontive-python/commit/e7a170edf442ad874fb2bc63a4d73b7ee4b6e921))
* decisions, entitlement holds and access explanation, regenerated from pontive-sdk-gen cfcbbf4 ([c77dbba](https://github.com/pontivehq/pontive-python/commit/c77dbba21ebcef03ad1a761b2a3390b906208c27))

## [0.17.1](https://github.com/pontivehq/pontive-python/compare/v0.17.0...v0.17.1) (2026-12-15)


### Bug Fixes

* a field the API may answer null, or lets you set to null, is typed T | None, regenerated from pontive-sdk-gen 95734e7 ([995ce48](https://github.com/pontivehq/pontive-python/commit/995ce4851a631f8b6aa91eaa885949996f989840))
* a request field is typed T | None only where null clears it, regenerated from pontive-sdk-gen f82447b ([8392f3f](https://github.com/pontivehq/pontive-python/commit/8392f3f3a6788ffbb17357a8ad65eb9336980112))

## [0.17.0](https://github.com/pontivehq/pontive-python/compare/v0.16.0...v0.17.0) (2026-12-15)


### Features

* actor limits' refusals as typed errors, and actor_limit_reached reads the limit that refused off a check or consume ([06b6476](https://github.com/pontivehq/pontive-python/commit/06b64765455959f882580a1871ae659861ceb613))


### Documentation

* the billing namespace says what it holds, regenerated from pontive-sdk-gen 9f96e34 ([2aaf527](https://github.com/pontivehq/pontive-python/commit/2aaf5271928ae5a9844089e2778053593988e38f))

## [0.16.0](https://github.com/pontivehq/pontive-python/compare/v0.15.0...v0.16.0) (2026-12-15)


### Features

* actor limits and the Last used badge setting, regenerated from management-api 451cd2b ([2f215f9](https://github.com/pontivehq/pontive-python/commit/2f215f990fbc321ec56b03f18c5d07dee87d9c4a))

## [0.15.0](https://github.com/pontivehq/pontive-python/compare/v0.14.0...v0.15.0) (2026-12-15)


### Features

* **platform:** preview and upgrade a project to b2b, with typed refusals ([06ae8ae](https://github.com/pontivehq/pontive-python/commit/06ae8ae49eb4583b2e18cea7542457384f40570e))


### Bug Fixes

* **platform:** create_secret_key takes the usage_ingest and usage_consume roles ([20d46ef](https://github.com/pontivehq/pontive-python/commit/20d46efef3a3188f30e7037e47304f0c411b7d77))

## [0.14.0](https://github.com/pontivehq/pontive-python/compare/v0.13.0...v0.14.0) (2026-12-15)


### Features

* no user billing subject, regenerated from management-api 313f29e ([00fad44](https://github.com/pontivehq/pontive-python/commit/00fad44e3a61eedb3b88ffafafee329f769e9952))

## [0.13.0](https://github.com/pontivehq/pontive-python/compare/v0.12.0...v0.13.0) (2026-12-14)


### Features

* the principal reads the third_party_client claim as third_party_client ([25e263a](https://github.com/pontivehq/pontive-python/commit/25e263acbb39997b5ebe4f3d5b09fe35d650b80a))
* usage.from_token and track, and entitlements.from_token with check and consume, sync and async ([b79f48d](https://github.com/pontivehq/pontive-python/commit/b79f48dad54c6c225ee435bb89b1ca72804e2ddd))

## [0.12.0](https://github.com/pontivehq/pontive-python/compare/v0.11.0...v0.12.0) (2026-12-14)


### Features

* usage attribution on ingest, check and consume, and the paying Customer lookup, regenerated from management-api b7fe2e2 ([355f87e](https://github.com/pontivehq/pontive-python/commit/355f87e86cd2051c3252291e9b59d7799fb562be))

## [0.11.0](https://github.com/pontivehq/pontive-python/compare/v0.10.1...v0.11.0) (2026-12-10)


### Features

* approval rules take callers, agent_ids and acting, regenerated from management-api aba2388 ([4e0d30c](https://github.com/pontivehq/pontive-python/commit/4e0d30cf5e6de986bde5b0505848222584c6dbba))

## [0.10.1](https://github.com/pontivehq/pontive-python/compare/v0.10.0...v0.10.1) (2026-12-10)


### Bug Fixes

* an approval gate Pontive cannot answer fails closed as approval_unavailable ([0b0921e](https://github.com/pontivehq/pontive-python/commit/0b0921e3172d866086a9b27938e84d8e45fae18b))

## [0.10.0](https://github.com/pontivehq/pontive-python/compare/v0.9.0...v0.10.0) (2026-12-09)


### Features

* management clients for approval rules and requests, make-default, and billing alerts, coupons and package migrations ([5c11c48](https://github.com/pontivehq/pontive-python/commit/5c11c48f79163bdaa2946fc3d6ce9fb2ea7bacc2))

## [0.9.0](https://github.com/pontivehq/pontive-python/compare/v0.8.0...v0.9.0) (2026-12-09)


### Features

* agent approvals, with tool gates, approval-required checks and a CIBA client ([9efc77f](https://github.com/pontivehq/pontive-python/commit/9efc77fdaaded4cdf05f5507f201d06d92bc78b2))


### Bug Fixes

* check a root permission on the instance id, and leave gated items out of a filter by default ([c14411a](https://github.com/pontivehq/pontive-python/commit/c14411a7bd74f16da8bbea718e40b12788cb2928))

## [0.8.0](https://github.com/pontivehq/pontive-python/compare/v0.7.0...v0.8.0) (2026-12-05)


### Features

* a token's subject is user_, sa_ or agt_, and ids take the pontive-spec 50 prefixes ([48b2c2c](https://github.com/pontivehq/pontive-python/commit/48b2c2cbda6afbd0eb0097d6451d201a5e89f437))

## [0.7.0](https://github.com/pontivehq/pontive-python/compare/v0.6.0...v0.7.0) (2026-12-04)


### Features

* **platform:** regenerated for the sandbox environment and the workspace audit log ([50571e7](https://github.com/pontivehq/pontive-python/commit/50571e73b267d0e0d44caf06f3c9a9557c403c45))


### Bug Fixes

* **management:** an invoice's test flag reads true in a sandbox instance ([cb57d32](https://github.com/pontivehq/pontive-python/commit/cb57d327a79d270994718008b013bd7e2e1d1f1d))
* **management:** read the region from the sandbox and production secret key shapes ([a960255](https://github.com/pontivehq/pontive-python/commit/a96025574f83706d060f8b66bfd1e8092a119ed7))

## [0.6.0](https://github.com/pontivehq/pontive-python/compare/v0.5.0...v0.6.0) (2026-12-04)


### Features

* **management:** the login ID policy is authn.login_id_policy ([ba13988](https://github.com/pontivehq/pontive-python/commit/ba139889a51278ee7c6ee04139cf9aa519d26763))


### Bug Fixes

* **management:** billing event names carry no billing. prefix in the generated docs ([95ad2ab](https://github.com/pontivehq/pontive-python/commit/95ad2ab71565307baf23a71c87a04a6f8cce5815))

## [0.5.0](https://github.com/pontivehq/pontive-python/compare/v0.4.0...v0.5.0) (2026-12-04)


### Features

* **management:** the Customer's access replaces the subject state ([7c07fa5](https://github.com/pontivehq/pontive-python/commit/7c07fa5cd7864424014c37dec542eca88c20a173))
* the platform API client, pontive.Platform and AsyncPlatform ([6b4c1db](https://github.com/pontivehq/pontive-python/commit/6b4c1dbd2be8bcc764587453f8d4cc2562ea20fd))

## [0.4.0](https://github.com/pontivehq/pontive-python/compare/v0.3.0...v0.4.0) (2026-12-04)


### Features

* billing currencies and the end customer's customers are paged lists ([ebffdac](https://github.com/pontivehq/pontive-python/commit/ebffdac02b7e9ce172f3d50c37590e8deecca086))


### Bug Fixes

* a burst of requests after a key rotation never refuses a token the new key signed ([48ec89b](https://github.com/pontivehq/pontive-python/commit/48ec89b14d77b7df6f12f4a7c5e931bf54262239))

## [0.3.0](https://github.com/pontivehq/pontive-python/compare/v0.2.0...v0.3.0) (2026-12-04)


### Features

* **management:** billing's operations take and return typed dicts ([f9a846e](https://github.com/pontivehq/pontive-python/commit/f9a846e8094c288be8eaa80be99e9217be930f02))

## [0.2.0](https://github.com/pontivehq/pontive-python/compare/v0.1.0...v0.2.0) (2026-12-03)


### Features

* **management:** the management API client, generated from the API's OpenAPI documents ([cf139c6](https://github.com/pontivehq/pontive-python/commit/cf139c6a3842061b4c156c7adfeafcbd29adc13f))


### Bug Fixes

* **management:** the signed-in user's routes are called on the instance's auth domain ([1671319](https://github.com/pontivehq/pontive-python/commit/167131935807ea6bd834ce514fce9cecf5c4ffff))


### Documentation

* the TypeScript SDK is @pontive/server ([d80c725](https://github.com/pontivehq/pontive-python/commit/d80c725f9ae5650a2ac17cba454b5d402747a7ae))

## 0.1.0 (2026-12-03)


### Features

* the Pontive SDK for Python, at parity with pontkit-server ([68afc01](https://github.com/pontivehq/pontive-python/commit/68afc018c33c0fe95edf16e1c787752e1154de21))
