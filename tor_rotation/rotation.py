"""Pure scheduling logic for rotating onion service epochs."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class RotationWindow:
    """The epoch roles that should be active at one instant."""

    current_epoch: int
    seconds_into_epoch: float
    seconds_until_boundary: float
    desired_epochs: frozenset[int]


def validate_rotation_parameters(
    interval_seconds: int,
    overlap_seconds: int,
    prepublish_seconds: int,
) -> None:
    """Validate timing values and prevent permanently overlapping windows."""

    if interval_seconds <= 0:
        raise ValueError("interval_seconds must be greater than zero")
    if overlap_seconds < 0:
        raise ValueError("overlap_seconds must not be negative")
    if prepublish_seconds < 0:
        raise ValueError("prepublish_seconds must not be negative")
    if overlap_seconds >= interval_seconds:
        raise ValueError("overlap_seconds must be smaller than interval_seconds")
    if prepublish_seconds >= interval_seconds:
        raise ValueError("prepublish_seconds must be smaller than interval_seconds")
    if overlap_seconds + prepublish_seconds >= interval_seconds:
        raise ValueError(
            "overlap_seconds + prepublish_seconds must be smaller than the interval"
        )


def rotation_window(
    unix_time: float,
    interval_seconds: int,
    overlap_seconds: int,
    prepublish_seconds: int,
    *,
    origin_unix: int = 0,
) -> RotationWindow:
    """Return the epochs that should be active at the supplied UNIX time.

    The current epoch is always active. The previous epoch remains active during
    the overlap at the beginning of an epoch. The next epoch is created during
    the prepublication window at the end of an epoch.
    """

    validate_rotation_parameters(
        interval_seconds,
        overlap_seconds,
        prepublish_seconds,
    )
    if unix_time < origin_unix:
        raise ValueError("unix_time must not be earlier than origin_unix")

    elapsed = unix_time - origin_unix
    current_epoch = int(elapsed // interval_seconds)
    seconds_into = elapsed % interval_seconds
    seconds_until_boundary = interval_seconds - seconds_into

    desired = {current_epoch}
    if current_epoch > 0 and seconds_into < overlap_seconds:
        desired.add(current_epoch - 1)
    if prepublish_seconds > 0 and seconds_until_boundary <= prepublish_seconds:
        desired.add(current_epoch + 1)

    return RotationWindow(
        current_epoch=current_epoch,
        seconds_into_epoch=seconds_into,
        seconds_until_boundary=seconds_until_boundary,
        desired_epochs=frozenset(desired),
    )


def seconds_until_schedule_change(
    unix_time: float,
    interval_seconds: int,
    overlap_seconds: int,
    prepublish_seconds: int,
    *,
    origin_unix: int = 0,
) -> float:
    """Return the time until an epoch role is expected to change."""

    window = rotation_window(
        unix_time,
        interval_seconds,
        overlap_seconds,
        prepublish_seconds,
        origin_unix=origin_unix,
    )
    phase = window.seconds_into_epoch
    candidates = [window.seconds_until_boundary]

    if overlap_seconds > 0 and phase < overlap_seconds:
        candidates.append(overlap_seconds - phase)

    prepublish_start = interval_seconds - prepublish_seconds
    if prepublish_seconds > 0 and phase < prepublish_start:
        candidates.append(prepublish_start - phase)

    positive = [candidate for candidate in candidates if candidate > 0]
    return min(positive) if positive else 0.1
