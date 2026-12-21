from lib import fetch_user


def names(ids):
    return [fetch_user(i)["name"] for i in ids]
