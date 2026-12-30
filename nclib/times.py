"""Times of the week, as the files have them: mon-fri/08:00-17:00.

Inside, a time is a list of (first minute, minute after the last one) of a
week that begins on Monday. So midnight and the end of the week are nothing
special, and what is left out can be taken away.
"""

import re

DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
DAY = 24 * 60
WEEK = 7 * DAY

ITEM_RE = re.compile(r"(?:([a-z]{3})(?:-([a-z]{3}))?)?(/)?(?:(\d\d):(\d\d)-(\d\d):(\d\d))?")


def joined(spans):
    """Return the spans in order, those that touch as one."""
    found = []

    for start, end in sorted(spans):
        if found and start <= found[-1][1]:
            found[-1] = (found[-1][0], max(end, found[-1][1]))
        else:
            found.append((start, end))

    return found


def read_item(text):
    """Return the spans of one item, a ValueError tells that it is none."""
    match = ITEM_RE.fullmatch(text)
    first, last, slash, *clock = match.groups() if match else [None] * 7

    if not match or bool(slash) != bool(first and clock[0]) or not (first or clock[0]) or {first, last} - {None, *DAYS}:
        raise ValueError(text)

    begin, until = 0, DAY

    if clock[0]:
        hours = [int(part) for part in clock]
        begin, until = hours[0] * 60 + hours[1], hours[2] * 60 + hours[3]

        if hours[1] > 59 or hours[3] > 59 or begin >= DAY or until > DAY or begin == until:
            raise ValueError(text)

    # Over midnight it belongs to the day that it begins on
    until += DAY if until < begin else 0
    low = DAYS.index(first) if first else 0
    count = (DAYS.index(last or first) - low) % 7 + 1 if first else 7
    found = []

    for day in range(low, low + count):
        start, end = (day % 7) * DAY + begin, (day % 7) * DAY + until
        found += [(start, end)] if end <= WEEK else [(start, WEEK), (0, end - WEEK)]

    return joined(found)


def rest(spans):
    """Return the week without the spans."""
    edges = [0] + [edge for span in joined(spans) for edge in span] + [WEEK]
    return [(start, end) for start, end in zip(edges[::2], edges[1::2]) if start < end]


def common(ours, theirs):
    """Return what is in both."""
    return joined((max(one[0], two[0]), min(one[1], two[1])) for one in ours for two in theirs if max(one[0], two[0]) < min(one[1], two[1]))


def week_of(values):
    """Return the spans of some items; a ! before one takes it away."""
    good = [span for value in values if not value.startswith("!") for span in read_item(value)]
    bad = [span for value in values if value.startswith("!") for span in read_item(value[1:])]

    if not good and bad:
        good = [(0, WEEK)]

    return common(joined(good), rest(bad)) if bad else joined(good)


def around(found):
    """Return pieces with those of the morning and the evening as one.

    That is for a firewall, which looks at the day and at the hour each alone:
    for it 22:00-06:00 on a Friday is both ends of that day.
    """
    for days, start, end in list(found):
        morning = next((one for one in found if one[0] == days and one[1] == 0 and one[2] < start), None)

        if end == DAY and morning:
            found[found.index(morning)] = (days, start, morning[2])
            found.remove((days, start, end))

    return found


def pieces(spans, shift=0):
    """Return a time as (days, start, end), as a firewall can have it.

    DAYS is empty for every day, and the end is DAY for midnight. An end that
    is before the start stands for both ends of the same day, see around().

    SHIFT is for one whose days do not begin at midnight, but that many
    minutes after it.
    """
    return around(by_day(spans, shift))


def by_day(spans, shift=0):
    """Return the same with nothing that goes over midnight."""
    spans = joined(spans)
    every = [[(max(start, day * DAY) - day * DAY, min(end, (day + 1) * DAY) - day * DAY) for start, end in spans if start < (day + 1) * DAY and end > day * DAY] for day in range(7)]

    if all(one == every[0] for one in every):
        return [((), start, end) for start, end in every[0]]

    edges = sorted({day * DAY + offset for day in range(8) for offset in (0, shift % DAY)})
    hours = {}

    for start, end in spans:
        cuts = [start] + [edge for edge in edges if start < edge < end] + [end]

        for first, last in zip(cuts, cuts[1:]):
            begin = first % DAY
            hours.setdefault((begin, begin + last - first), set()).add((first - shift) // DAY % 7)

    return [(tuple(sorted(days)) if len(days) < 7 else (), start, end) for (start, end), days in sorted(hours.items(), key=lambda one: (min(one[1]), one[0]))]


def clock(minutes):
    """Return minutes as a time of the day."""
    return f"{minutes // 60:02}:{minutes % 60:02}"


def text_of(spans):
    """Return a time as the files have it."""
    found = []
    every = by_day(spans)

    # Without a day it goes over midnight in the files too
    for days, start, end in every if any(days for days, _, _ in every) else around(every):
        hours = "" if (start, end) == (0, DAY) else f"{clock(start)}-{clock(end)}"
        runs = []

        for day in days:
            if runs and runs[-1][1] == day - 1:
                runs[-1][1] = day
            else:
                runs.append([day, day])

        names = [DAYS[first] + (f"-{DAYS[last]}" if last > first else "") for first, last in runs]
        found += ["/".join(filter(None, [name, hours])) for name in names or [""]]

    # The whole week has no words of its own
    return ",".join(found) or "mon-sun"


def zone(minutes):
    """Return how far a clock is from UTC."""
    return f"UTC{'-' if minutes < 0 else '+'}{clock(abs(minutes))}"
