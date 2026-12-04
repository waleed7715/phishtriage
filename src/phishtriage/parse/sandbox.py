import multiprocessing
import resource
from collections.abc import Callable
from multiprocessing.connection import Connection

from phishtriage.parse.errors import ParseError, ParseTimeout, ResourceExceeded
from phishtriage.parse.limits import DEFAULT_LIMITS, ParseLimits


def _all_subclasses(cls: type[ParseError]) -> list[type[ParseError]]:
    found, stack = [cls], [cls]
    while stack:
        for sub in stack.pop().__subclasses__():
            found.append(sub)
            stack.append(sub)
    return found


_ERRORS: dict[str, type[ParseError]] = {c.__name__: c for c in _all_subclasses(ParseError)}


def run_sandboxed[T](
    func: Callable[[bytes, ParseLimits], T], raw: bytes, limits: ParseLimits = DEFAULT_LIMITS
) -> T:
    """
    Run a function in a sandboxed environment with resource limits.

    Args:
        func: The function to run, which takes raw bytes and parse limits as arguments.
        raw: The raw bytes to be processed by the function.
        limits: The resource limits to apply during execution.
    """

    ctx = multiprocessing.get_context("spawn")
    parent_conn, child_conn = ctx.Pipe(duplex=False)

    process = ctx.Process(target=_child_main, args=(child_conn, func, raw, limits))

    try:
        process.start()
        child_conn.close()  # Close the child end in the parent process

        if not parent_conn.poll(limits.sandbox_wall_seconds):
            raise ParseTimeout("Sandbox execution timed out.")

        try:
            message = parent_conn.recv()
        except EOFError:
            process.join()
            raise ResourceExceeded(f"Child exited with code {process.exitcode}.") from None

        process.join()

        if message[0] == "ok":
            result: T = message[1]
            return result

        _, error_name, detail = message

        error_cls = _ERRORS.get(error_name, ParseError)
        raise error_cls(detail)

    finally:
        if process.is_alive():
            process.kill()
            process.join()

        parent_conn.close()


def _child_main(
    conn: Connection, func: Callable[[bytes, ParseLimits], object], raw: bytes, limits: ParseLimits
) -> None:
    """
    The main function for the child process that runs the sandboxed function.

    Args:
        conn: The connection to send results back to the parent process.
        func: The function to run in the sandboxed environment.
        raw: The raw bytes to be processed by the function.
        limits: The resource limits to apply during execution.
    """

    try:
        resource.setrlimit(
            resource.RLIMIT_AS, (limits.sandbox_memory_bytes, limits.sandbox_memory_bytes)
        )
        resource.setrlimit(
            resource.RLIMIT_CPU, (limits.sandbox_cpu_seconds, limits.sandbox_cpu_seconds + 1)
        )
        resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))  # Block file writes
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))  # Prevent core dumps

        result = func(raw, limits)
        conn.send(("ok", result))

    except ParseError as e:
        conn.send(("error", type(e).__name__, e.detail))

    except MemoryError:
        conn.send(("error", "ResourceExceeded", "memory"))

    except Exception as e:
        conn.send(("error", "ParseError", type(e).__name__))

    finally:
        conn.close()
