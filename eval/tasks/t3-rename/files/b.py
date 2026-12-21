import lib


def first(uid):
    return lib.fetch_user(uid)["id"]
