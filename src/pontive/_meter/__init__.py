"""
The metered LLM transport's engine (pontive-spec 57 §7.3, §7.4), shared by
``pontive.ai`` and ``client.ai``: the wire formats in :mod:`.wire`, one
call's decision in :mod:`.engine`, and the httpx and httpx2 transports in
:mod:`.transport`. Nothing here imports a provider SDK.
"""
