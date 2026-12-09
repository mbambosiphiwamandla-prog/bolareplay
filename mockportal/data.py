"""Synthetic seed data for the mock school parent portal.

Every record is fictional. Names, SA ID numbers, addresses, phone
numbers and fee balances are generated from a fixed seed and do not
describe real people. The generated SA ID numbers deliberately use 9
as the citizenship digit (real IDs use 0 or 1) so they can never be
mistaken for real identity numbers.
"""

import random

FIRST_NAMES = [
    "Ayanda", "Bongani", "Cebisile", "Dumisani", "Fikile", "Gugu",
    "Hlengiwe", "Jabulani", "Khanyisile", "Lindiwe", "Mandla", "Nandi",
    "Nokuthula", "Phumzile", "Siboniso", "Thandiwe", "Vusi", "Zanele",
    "Mpho", "Karabo", "Lerato", "Tshepo", "Naledi", "Kagiso",
]

LAST_NAMES = [
    "Dlamini", "Nkosi", "Ndlovu", "Mkhize", "Zulu", "Cele", "Gumede",
    "Mthembu", "Sithole", "Nxumalo", "Khumalo", "Buthelezi", "Mnguni",
    "Hadebe", "Shange", "Madiya", "Pillay", "Naidoo", "Govender",
]

STREETS = [
    "Acacia Avenue", "Ilanga Road", "Umdoni Crescent", "King Cetshwayo Highway",
    "Mangosuthu Drive", "Inanda Road", "Sarnia Road", "Bluff Road",
    "Umbilo Road", "Berea Road", "Florida Road", "Problem Mkhize Road",
]

SUBURBS = [
    ("Umlazi", "Durban", "4031"),
    ("KwaMashu", "Durban", "4360"),
    ("Inanda", "Durban", "4309"),
    ("Pinetown", "Durban", "3610"),
    ("Chatsworth", "Durban", "4092"),
    ("Phoenix", "Durban", "4068"),
    ("Umtentweni", "Port Shepstone", "4235"),
    ("Empangeni", "Empangeni", "3880"),
]


def synthetic_sa_id(rng):
    """13-digit synthetic SA ID. Citizenship digit is 9 = never a real ID."""
    yy = rng.randint(55, 98)
    mm = rng.randint(1, 12)
    dd = rng.randint(1, 28)
    ssss = rng.randint(0, 9999)
    return f"{yy:02d}{mm:02d}{dd:02d}{ssss:04d}98{rng.randint(0, 9)}"


def generate_parents(count=250, seed=42):
    """Deterministically generate `count` fictional parent records."""
    rng = random.Random(seed)
    parents = []
    for i in range(1, count + 1):
        first = rng.choice(FIRST_NAMES)
        last = rng.choice(LAST_NAMES)
        street_no = rng.randint(1, 480)
        street = rng.choice(STREETS)
        suburb, city, postal = rng.choice(SUBURBS)
        parents.append({
            "parent_id": f"parent-{i:04d}",
            "full_name": f"{first} {last}",
            "sa_id_number": synthetic_sa_id(rng),
            "email": f"{first.lower()}.{last.lower()}{i}@example.co.za",
            "phone": f"+27{rng.choice([60, 61, 62, 63, 71, 72, 73, 74, 76, 78, 79, 81, 82, 83, 84])}{rng.randint(1000000, 9999999)}",
            "address": f"{street_no} {street}, {suburb}, {city}, {postal}",
            "fee_balance_zar": round(rng.uniform(0, 14500), 2),
            "school": rng.choice([
                "Umlazi Comtech High", "Sinethemba Primary",
                "KwaMashu Secondary", "Port Shepstone High",
            ]),
        })
    return parents
