import pytest

from sentinelai import export


@pytest.mark.parametrize(
    ("n", "text"),
    [
        (1, "1st"),
        (2, "2nd"),
        (3, "3rd"),
        (4, "4th"),
        (11, "11th"),
        (12, "12th"),
        (13, "13th"),
        (21, "21st"),
        (112, "112th"),
        (222, "222nd"),
    ],
)
def test_ordinal(n: int, text: str) -> None:
    assert export._ordinal(n) == text
