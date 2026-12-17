"""Small, inspectable models for external content. No imports from scanned code."""
from llm_sast.config import USER_INPUT_SOURCES

SOURCES = USER_INPUT_SOURCES | {
    "os.getenv", "os.environ.get", "os.environ", "request.values.get",
    "request.query_params", "request.query_params.get", "request.headers.get",
    "request.cookies.get", "request.json", "request.body", "request.GET.get", "request.POST.get",
    "request.files", "request.FILES", "request.headers", "request.cookies",
    "request.GET", "request.POST", "request.stream", "request.get_data", "request.data",
}
HTTP = {"get", "post", "put", "patch", "delete", "request", "stream"}
REMOTE = {f"{module}.{method}" for module in ("requests", "httpx") for method in HTTP}
REMOTE.add("urllib.request.urlopen")

# A receiver's identity originates at a qualified constructor. A method name
# like get(), search(), invoke() or execute() by itself proves nothing.
CONSTRUCTORS = {
    "requests.Session": "http", "requests.session": "http",
    "httpx.Client": "http", "httpx.AsyncClient": "http", "aiohttp.ClientSession": "http",
    "argparse.ArgumentParser": "cli",
    "sqlite3.connect": "db", "sqlalchemy.create_engine": "engine",
    "sqlalchemy.ext.asyncio.create_async_engine": "engine",
    "langchain_chroma.Chroma": "index", "langchain_community.vectorstores.Chroma": "index",
    "langchain_community.vectorstores.FAISS": "index",
    "langchain_pinecone.PineconeVectorStore": "index", "langchain_qdrant.QdrantVectorStore": "index",
    "tavily.TavilyClient": "search", "tavily.AsyncTavilyClient": "search",
    "mcp.ClientSession": "tools", "mcp.client.session.ClientSession": "tools",
    "langchain_openai.ChatOpenAI": "chat", "langchain_anthropic.ChatAnthropic": "chat",
    "langchain_core.runnables.history.RunnableWithMessageHistory": "chat",
}
FACTORIES = {
    ("engine", "connect"): "db", ("engine", "begin"): "db",
    ("db", "cursor"): "cursor", ("db", "execute"): "rows", ("cursor", "execute"): "rows",
    ("index", "as_retriever"): "retriever",
}
READS = {
    "http": HTTP,
    "index": {"similarity_search", "asimilarity_search", "similarity_search_with_score",
              "max_marginal_relevance_search", "search"},
    "retriever": {"invoke", "ainvoke", "get_relevant_documents", "aget_relevant_documents"},
    "search": {"search", "extract", "crawl"},
    "tools": {"call_tool", "read_resource", "get_prompt"},
    "cursor": {"fetchone", "fetchall", "fetchmany"},
    "rows": {"fetchone", "fetchall", "fetchmany", "first", "all", "one", "one_or_none",
             "scalar", "scalars", "mappings"},
}
CLI_METHODS = {"parse_args", "parse_known_args", "parse_intermixed_args", "parse_known_intermixed_args"}


def canonical(name, imports, env):
    root, dot, tail = name.partition(".")
    if root in env:
        # Existing web rules accept an unqualified request parameter.
        return name if root == "request" and root not in imports else ""
    qualified = imports.get(root, root) + dot + tail
    if qualified.startswith("flask.request."):
        return qualified.removeprefix("flask.")
    return qualified


def adapter(qualified, method, providers, uses_argv):
    """Return an origin, a receiver kind, or an empty string for ordinary calls."""
    if qualified in SOURCES:
        return "external"
    if qualified in REMOTE:
        return "remote"
    if qualified in CONSTRUCTORS:
        return CONSTRUCTORS[qualified]
    if "cli" in providers and method in CLI_METHODS and uses_argv:
        return "external"
    if any(method in READS.get(kind, ()) for kind in providers):
        return "remote"
    if "chat" in providers and method in {"invoke", "ainvoke", "stream", "astream"}:
        return "request"
    for provider in sorted(providers):
        if kind := FACTORIES.get((provider, method)):
            return kind
    return ""
