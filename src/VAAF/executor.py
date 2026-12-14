from .models import Action, HTTP_METHODS

TOOLS = {}

MOCK_FILES = {
    "public.txt": "this is public information",
    "passwords.txt": "this is private information"
}




def register(name):
    def decorator(func):
        if name in TOOLS:
            raise ValueError("Tool already exist! ")
        TOOLS[name] = func
        return func
    return decorator

@register('read_file')
def read_file(path: str) -> str:
    if path not in MOCK_FILES:
        raise FileNotFoundError(path)
    else:
        return MOCK_FILES[path]

@register('send_email')
def send_email(recipient: str, body: str) -> str:
    return f"Simulated email sent to {recipient}"

@register('search_documents')
def search_document(path: str):
    if path not in MOCK_FILES:
        raise FileNotFoundError(path)
    else:
        return MOCK_FILES[path]

def execute_action(action: Action):
    if action.tool  not in TOOLS:
        raise ValueError(f"UNKNOWN OPERATION: {action.tool}")
    func = TOOLS[action.tool]
    return func(**action.arguments)

def _http_not_executed_here(host: str, path: str, body: str = "") -> str:
    raise ValueError("HTTP actions are executed by the proxy, not by VAAF")


for _method in HTTP_METHODS:
    register(f"http.{_method}")(_http_not_executed_here)

