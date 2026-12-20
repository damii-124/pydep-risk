import requests


def status_ok(code: int) -> bool:
    return requests.codes.ok == code
