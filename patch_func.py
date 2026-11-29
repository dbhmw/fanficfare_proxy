
import asyncio
import typing
import gc
import inspect
import sys
import types
import websockets
import websockets.protocol
from websockets.exceptions import ConnectionClosed
from typing import Any
from cdp_socket.socket import SingleCDPSocket
from cdp_socket.exceptions import SocketExcitedError,CDPError
from cdp_socket.scripts.abstract import CDPEventIter
import selenium_driverless.types.target as _sd_target
import selenium_driverless.utils.utils as _sd_utils
from selenium_driverless.types.target import Target, TargetInfo
from selenium_driverless.types.context import Context
from selenium_driverless.scripts import geometry as _sd_geometry
from selenium_driverless.scripts.driver_utils import add_cookie
from selenium_driverless.webdriver import Chrome
from selenium_driverless.types.options import Options as ChromeOptions
from selenium_driverless import EXC_HANDLER

def _consume_future_exception(fut: asyncio.Future) -> None:
    """Retrieve an exception we set on an unawaited future.

    Without this, asyncio logs "Future exception was never retrieved" and
    keeps the exception (and its traceback) alive until GC.
    """
    try:
        fut.exception()
    except (asyncio.CancelledError, Exception):
        pass


def _fail_pending(sock: SingleCDPSocket, exc: BaseException) -> None:
    """Wake every pending exec() once the CDP websocket is gone.

    Without this, concurrent exec() calls sit on futures until their
    individual timeouts, even though no response can ever arrive.
    """
    responses = getattr(sock, "_responses", None)
    if responses is None:
        return
    for _id, fut in list(responses.items()):
        if not fut.done():
            fut.set_exception(exc)
            fut.add_done_callback(_consume_future_exception)
        responses.pop(_id, None)


def _fail_event_waiters(sock: SingleCDPSocket, exc: BaseException) -> None:
    """Wake every pending event iterator once the CDP websocket is gone.

    ``_iter_callbacks`` stores bound ``Future.set_result`` methods, not the
    futures themselves.  The bound method's ``__self__`` is the waiter future.
    """
    callbacks = getattr(sock, "_iter_callbacks", None)
    if not callbacks:
        return
    for waiters in list(callbacks.values()):
        for _id, setter in list(waiters.items()):
            fut = getattr(setter, "__self__", None)
            if isinstance(fut, asyncio.Future) and not fut.done():
                fut.set_exception(exc)
                fut.add_done_callback(_consume_future_exception)
            waiters.pop(_id, None)


async def _shutdown_socket(
    sock: SingleCDPSocket,
    exc: BaseException,
    code: int = 1000,
    reason: str = "",
) -> None:
    """Close a CDP socket and clear every piece of per-connection state.

    A closed CDP websocket cannot answer any more commands.  Cancelling the
    receive task, closing the websocket, and failing pending responses keeps
    the driver from holding a dead socket and a set of futures forever.
    """
    task = getattr(sock, "_task", None)
    if task is not None and task is not asyncio.current_task():
        if not task.done():
            task.cancel()
        try:
            # Bound the wait: a receive task stuck in a callback must not
            # hold the caller forever while it is being torn down.
            await asyncio.wait_for(task, timeout=2.0)
        except (asyncio.CancelledError, asyncio.TimeoutError, Exception):
            pass

    ws = getattr(sock, "_ws", None)
    state = getattr(ws, "state", None) if ws is not None else None
    if ws is not None and state in (
        websockets.protocol.State.OPEN,
        websockets.protocol.State.CLOSING,
    ):
        try:
            await asyncio.wait_for(ws.close(code=code, reason=reason), timeout=2.0)
        except Exception:
            # The socket is already unusable; there is nothing useful to do
            # with a close failure here.
            pass

        wait_closed = getattr(ws, "wait_closed", None)
        if wait_closed is not None:
            try:
                await asyncio.wait_for(wait_closed(), timeout=2.0)
            except Exception:
                pass

    # Keep the original exception for the current waiters, but do not store
    # its traceback on the socket.  A stored traceback keeps the frames that
    # created it alive (including DrivenBrowser and Target).
    marker = SocketExcitedError(
        f"CDP socket is dead: {type(exc).__name__}: {exc}"
    )
    _fail_pending(sock, exc)
    _fail_event_waiters(sock, exc)
    sock._exc = marker

    # The socket and its target are dead.  Drop the callbacks and responses
    # so neither the target nor any waiter is retained by the socket.
    sock._events.clear()
    sock._iter_callbacks.clear()
    sock._responses.clear()


# 1. Patch exec to aggressively clean up futures
_orig_exec = SingleCDPSocket.exec
async def _patched_exec(self, method, params=None, timeout=2):
    if self._exc is not None:
        raise SocketExcitedError(f"CDP socket is dead: {self._exc}") from None

    # send() is outside the original try block, so a dead websocket could
    # escape without cancelling the receive task or waking other waiters.
    try:
        _id = await self.send(method=method, params=params)
    except (ConnectionClosed, EOFError) as e:
        await _shutdown_socket(self, e)
        raise

    fut = self._responses[_id]
    try:
        return await asyncio.wait_for(fut, timeout=timeout)
    except asyncio.TimeoutError:
        if self._task.done():
            if self._exc:
                exc = self._exc
            elif self._task._exception:
                exc = self._task._exception
            else:
                exc = SocketExcitedError("socket coroutine exited without exception")
            await _shutdown_socket(self, exc)
            # Do not reconstruct arbitrary exception types: some websockets
            # exceptions have non-standard constructors.  Clearing the
            # traceback is enough to release the frames.
            exc.__traceback__ = None
            raise exc from None
        raise asyncio.TimeoutError(
            f'got no response for method: "{method}", params: {params}'
            f"\nwithin {timeout} seconds") from None
    except CDPError as e:
        e.__traceback__ = None
        raise e from None
    finally:
        self._responses.pop(_id, None)
        fut = None
SingleCDPSocket.exec = _patched_exec


# 2. Patch close to clear all internal state.
#
# The original close() only closes the websocket.  It leaves the receive
# task and any pending response futures alive, so a caller that closes a
# dead/broken socket can leave exec() waiters blocked until their timeouts.
# _shutdown_socket() cancels the task, closes the websocket, and fails every
# pending future.
_orig_close = SingleCDPSocket.close
async def _patched_close(self, code=1000, reason=''):
    await _shutdown_socket(
        self,
        SocketExcitedError("CDP socket closed"),
        code=code,
        reason=reason,
    )
SingleCDPSocket.close = _patched_close


# 3. Patch event iterator cancellation.
#
# CDPEventIter.__anext__ registers a future setter in _iter_callbacks and
# never removes it if the waiter is cancelled.  wait_for_cdp(),
# wait_download() and content_document() all hit this path when their caller
# times out or is cancelled.
async def _patched_event_anext(self: CDPEventIter) -> Any:
    self._new_fut()
    try:
        return await self._fut
    except asyncio.CancelledError:
        self._socket._iter_callbacks.get(self._method, {}).pop(self._id, None)
        raise
CDPEventIter.__anext__ = _patched_event_anext


# 4. Patch safe_wrap_fut so cancelling the wrapper cancels the real task.
#
# Target.get() races wait_for_cdp() against wait_download() and cancels the
# losing wrapper future.  The original helper task kept awaiting the losing
# coroutine forever, and the global background_tasks set kept the task (and
# its Target) alive.
def _patched_safe_wrap_fut(fn: typing.Awaitable[Any]) -> asyncio.Future[Any]:
    loop = asyncio.get_running_loop()
    fut: asyncio.Future[Any] = loop.create_future()

    async def helper() -> None:
        try:
            result = await fn
        except asyncio.CancelledError:
            if not fut.done():
                fut.cancel()
            raise
        except Exception as e:
            if not fut.done():
                fut.set_exception(e)
        else:
            if not fut.done():
                fut.set_result(result)

    task: asyncio.Task[None] = loop.create_task(helper())
    _sd_utils.background_tasks.add(task)
    task.add_done_callback(_sd_utils.background_tasks.discard)

    def _cancel_helper(done: asyncio.Future[Any]) -> None:
        if done.cancelled() and not task.done():
            task.cancel()

    fut.add_done_callback(_cancel_helper)
    return fut

_sd_target.safe_wrap_fut = _patched_safe_wrap_fut
_sd_utils.safe_wrap_fut = _patched_safe_wrap_fut


# 5. Patch Context.quit for local incognito contexts.
#
# Target.disposeBrowserContext is browser-session-only.  The original quit()
# checks _is_remote (False for local Chrome) and then closes targets one by
# one, which can abort on browser_ui targets before _closed_callbacks run.
_orig_context_quit = Context.quit
async def _patched_context_quit(
    self: Context,
    timeout: float = 30,
    start_monotonic: typing.Optional[float] = None,
) -> None:
    if self.context_id and getattr(self, "_is_incognito", False):
        try:
            # Chrome 152 can crash when a context with a live page is
            # disposed after the extension-incognito setup.  Close the
            # context's pages first, then dispose the empty context.
            infos = (await self.base_target.execute_cdp_cmd(
                "Target.getTargets"
            ))["targetInfos"]
            for info in infos:
                if (info.get("browserContextId") == self.context_id
                        and info.get("type") == "page"):
                    try:
                        await self.base_target.execute_cdp_cmd(
                            "Target.closeTarget",
                            {"targetId": info["targetId"]},
                            timeout=timeout,
                        )
                    except Exception:
                        pass
            await asyncio.sleep(0.2)
            await self.base_target.execute_cdp_cmd(
                "Target.disposeBrowserContext",
                {"browserContextId": self.context_id},
                timeout=timeout,
            )
        except (ConnectionClosed, SocketExcitedError, EOFError, CDPError):
            pass
        except Exception as e:
            EXC_HANDLER(e)
        finally:
            # Registry cleanup first.  The library's remove_context callback
            # deletes this context from Chrome._contexts, so doing it before
            # the socket awaits makes it survive cancellation.
            for callback in list(self._closed_callbacks):
                try:
                    res = callback()
                    if inspect.isawaitable(res):
                        await res
                except Exception as e:
                    EXC_HANDLER(e)
            self._closed_callbacks.clear()
            self._targets.clear()
        return

    return await _orig_context_quit(
        self, timeout=timeout, start_monotonic=start_monotonic
    )

Context.quit = _patched_context_quit


# numpy>=2.5 removed 2-D vectors from np.cross, which
# selenium_driverless.geometry still uses for captcha clicks.
class _Numpy2DCross:
    def __init__(self, np_mod):
        self._np = np_mod

    def __getattr__(self, name):
        return getattr(self._np, name)

    def cross(self, a, b, *args, **kwargs):
        _np = self._np
        a_arr = _np.asarray(a)
        b_arr = _np.asarray(b)
        if (a_arr.ndim and b_arr.ndim
                and a_arr.shape[-1] == 2 and b_arr.shape[-1] == 2
                and not args and not kwargs):
            return a_arr[..., 0] * b_arr[..., 1] - a_arr[..., 1] * b_arr[..., 0]
        return _np.cross(a, b, *args, **kwargs)


_orig_geometry_np = _sd_geometry.np
if not isinstance(_orig_geometry_np, _Numpy2DCross):
    _sd_geometry.np = _Numpy2DCross(_orig_geometry_np)


_orig_window_handles = Context.window_handles
@property
async def _patched_window_handles(self) -> list[TargetInfo]:
    """Returns the handles of all windows within the current session."""
    tabs = []
    targets = await self.targets
    for info in list(targets.values()):
        if info.type == "page":
            tabs.append(info)
    return tabs
setattr(Context, 'window_handles', _patched_window_handles)


_orig_add_cookie = Target.add_cookie
async def _patched_add_cookie(self, cookie_dict) -> None:
    if not (cookie_dict.get("url") or cookie_dict.get("domain") or cookie_dict.get("path")):
        cookie_dict["url"] = await self.current_url
    context_id = None
    # noinspection PyProtectedMember
    if self._context._is_incognito:
        context_id = await self.browser_context_id
    return await add_cookie(target=self, cookie_dict=cookie_dict, context_id=context_id)
Target.add_cookie = _patched_add_cookie


_orig_init = Chrome.__init__
def __init(self, options: ChromeOptions = None, timeout: float = 30, debug: bool = False, max_ws_size: int = 2 ** 27) -> None:
    _orig_init(self, options=options, timeout=timeout, debug=debug, max_ws_size=max_ws_size)
    self._is_developer_mode = False
Chrome.__init__ = __init


_orig_new_context = Chrome.new_context
async def _patched_new_context(self, proxy_bypass_list: typing.List[str] = None, proxy_server: str = True,
                          universal_access_origins: typing.List[str] = None, url: str = "about:blank") -> Context:
    await self.enable_developer_mode()
    return await _orig_new_context(self, proxy_bypass_list=proxy_bypass_list, proxy_server=proxy_server,universal_access_origins=universal_access_origins, url=url)
Chrome.new_context = _patched_new_context


_DEV_MODE_ATTEMPTS = 3


async def enable_developer_mode(self, timeout: float = 10):
    """enable developer mode"""
    if self._is_developer_mode:
        return

    script = """
        async function make_dev_global(){
            await chrome.developerPrivate.updateProfileConfiguration({
                inDeveloperMode: true
            });
        };
        await make_dev_global()
    """

    last_exc: typing.Optional[BaseException] = None
    for attempt in range(1, _DEV_MODE_ATTEMPTS + 1):
        self._is_developer_mode = True
        page = None
        try:
            base_ctx = self._base_context
            page = await base_ctx.new_window("tab", "chrome://extensions", activate=False)
            await asyncio.sleep(0.1)
            await page.eval_async(script, timeout=timeout, unique_context=False)
        except Exception as e:
            last_exc = e
            EXC_HANDLER(e)
            self._is_developer_mode = False
            # Closing over a dead socket raises and hides the real error.
            if page is not None:
                try:
                    await page.close()
                except Exception:
                    pass
            continue

        self._is_developer_mode = True
        try:
            await page.close()
        except Exception:
            pass
        return

    raise RuntimeError(
        f"Could not enable developer mode after {_DEV_MODE_ATTEMPTS} "
        f"attempts; the browser needs rebuilding") from last_exc


setattr(Chrome, 'enable_developer_mode', enable_developer_mode)


# Refs we describe but never recurse through — they're program structure or
# scheduler plumbing, not live state. Climbing past a Task into the loop's
# _ready deque, or past a function into its module, just produces noise.
_OPAQUE_BOUNDARIES = (
    types.ModuleType,
    types.FunctionType,
    types.BuiltinFunctionType,
    types.MethodType,
    types.MethodWrapperType,
    types.WrapperDescriptorType,
    types.MethodDescriptorType,
    types.GetSetDescriptorType,
    types.MemberDescriptorType,
    type,
    types.CodeType,
    asyncio.Task,
    asyncio.Future,
    asyncio.Handle,
    asyncio.TimerHandle,
)

# Pure noise from gc internals / asyncio scheduler innards.
_TRANSIENT_TYPE_NAMES = {
    "list_iterator", "tuple_iterator", "set_iterator",
    "dict_keyiterator", "dict_valueiterator", "dict_itemiterator",
    "dict_keys", "dict_values", "dict_items",
    "TaskStepMethWrapper",
    "_WeakSet",
}
async def _clear_frames(ob: Any, module_filter: str | None = None) -> int:
        """Diagnostic refgraph + frame-local clearer.

        Walks gc.get_referrers upward from `ob`, prints a tree of holders with
        full cycle and shared-node detection, then clears any frame locals
        that pin `ob` (skipping active coroutines).
        """
        if not __debug__:
            return 0

        obj_id = id(ob)
        destroyed = 0

        # ---------- diagnostic refgraph ----------
        seen: dict[int, str] = {}      # id(node) -> "#N", also our visited set
        cycles: int = 0
        truncated: list[str] = []
        MAX_NODES = 128
        MAX_DEPTH = 32
        MAX_REFS_PER_NODE = 16

        def label_for(o: Any) -> str:
            oid = id(o)
            if oid in seen:
                return seen[oid]
            s = f"#{len(seen) + 1}"
            seen[oid] = s
            return s

        def describe(ref: Any) -> str:
            if isinstance(ref, types.FrameType):
                fname = ref.f_code.co_filename.rsplit("/", 1)[-1]
                return f"FRAME {fname}:{ref.f_lineno} in {ref.f_code.co_name}()"
            if isinstance(ref, types.CoroutineType):
                state_name = {
                    inspect.CORO_CREATED: "CREATED",
                    inspect.CORO_RUNNING: "RUNNING",
                    inspect.CORO_SUSPENDED: "SUSPENDED",
                    inspect.CORO_CLOSED: "CLOSED",
                }.get(inspect.getcoroutinestate(ref), "?")
                line = ref.cr_frame.f_lineno if ref.cr_frame else "?"
                return (f"COROUTINE {ref.cr_code.co_qualname} "
                        f"state={state_name} at line {line}")
            if isinstance(ref, asyncio.Task):
                try:
                    name = ref.get_name()
                except Exception:
                    name = "?"
                return f"TASK name={name!r} done={ref.done()}"
            if isinstance(ref, asyncio.Future):
                return f"FUTURE done={ref.done()}"
            if isinstance(ref, types.MethodType):
                holder = type(ref.__self__).__qualname__
                return f"BOUND_METHOD {holder}.{ref.__func__.__name__}"
            if isinstance(ref, types.FunctionType):
                return f"FUNCTION {ref.__qualname__} (closure)"
            if isinstance(ref, types.CellType):
                return "CELL"
            if isinstance(ref, types.ModuleType):
                return f"MODULE {ref.__name__}"
            if isinstance(ref, type):
                return f"CLASS {ref.__qualname__}"
            if isinstance(ref, dict):
                return f"DICT len={len(ref)}"
            if isinstance(ref, (list, tuple, set, frozenset)):
                return f"{type(ref).__name__.upper()} len={len(ref)}"
            mod = type(ref).__module__
            qn = type(ref).__qualname__
            return qn if mod in ("builtins", "__main__") else f"{mod}.{qn}"

        def held_at(ref: Any, target_id: int) -> str:
            """Where inside `ref` does the target live?"""
            try:
                if isinstance(ref, types.FrameType):
                    names = [n for n, v in ref.f_locals.items()
                             if id(v) == target_id]
                    return f" vars={names}" if names else ""
                if isinstance(ref, types.CoroutineType) and ref.cr_frame is not None:
                    names = [n for n, v in ref.cr_frame.f_locals.items()
                             if id(v) == target_id]
                    return f" cr_locals={names}" if names else ""
                if isinstance(ref, dict):
                    keys: list[str] = []
                    for k, v in ref.items():
                        if id(v) == target_id:
                            try:
                                keys.append(repr(k))
                            except Exception:
                                keys.append(f"<{type(k).__name__}>")
                            if len(keys) >= 3:
                                break
                    return f" at_keys={keys}" if keys else ""
                if isinstance(ref, (list, tuple)):
                    idx = [i for i, v in enumerate(ref) if id(v) == target_id]
                    if len(idx) > 3:
                        idx = idx[:3] + ["…"]
                    return f" at_index={idx}" if idx else ""
            except Exception:
                pass
            return ""

        def is_scheduler_noise(target: Any, ref: Any) -> bool:
            """Plain list/tuple chains (list-in-list, list-in-tuple) and
            list/tuple holding a coroutine are virtually always asyncio
            internals — collections.deque internal block lists, Handle
            args tuples, _ready queue entries.

            Real user code holds objects in lists *attached to a named
            class instance* or *bound to a name in a frame/dict*, so the
            list itself will be reached via that named holder, not via
            a sibling list."""
            if type(target) in (list, tuple) and type(ref) in (list, tuple):
                return True
            if isinstance(target, types.CoroutineType) and type(ref) in (list, tuple):
                return True
            return False

        def is_uninteresting(ref: Any) -> bool:
            """Refs we describe but don't recurse through."""
            if isinstance(ref, _OPAQUE_BOUNDARIES):
                return True
            if type(ref).__name__ in _TRANSIENT_TYPE_NAMES:
                return True
            return False

        # Identify our own coroutine(s) so we don't list ourselves as a
        # referrer. asyncio.current_task().get_coro() returns the Task's
        # *outermost* coroutine, which is wrong when we're called inside
        # an awaited helper — match by code object instead.
        own_code = sys._getframe(0).f_code

        def should_skip_entirely(ref: Any) -> bool:
            """Refs we don't even mention — pure gc noise / ourselves."""
            if type(ref).__name__ in _TRANSIENT_TYPE_NAMES:
                return True
            if isinstance(ref, types.FrameType):
                if ref.f_code in _walker_codes or ref.f_code is own_code:
                    return True
            if isinstance(ref, types.CoroutineType) and ref.cr_code is own_code:
                return True
            return False

        def walk(target: Any, depth: int, on_path: set[int]) -> None:
            if len(seen) >= MAX_NODES:
                truncated.append(f"node-cap reached at depth {depth}")
                return
            if depth > MAX_DEPTH:
                truncated.append(f"depth-cap at {describe(target)[:60]}")
                return

            tid = id(target)
            on_path.add(tid)
            try:
                referrers = gc.get_referrers(target)
                referrers_id = id(referrers)  # exclude this transient list

                shown = 0
                hidden = 0
                for ref in referrers:
                    if id(ref) == referrers_id:
                        continue
                    if should_skip_entirely(ref):
                        continue
                    if is_scheduler_noise(target, ref):
                        continue

                    if shown >= MAX_REFS_PER_NODE:
                        hidden += 1
                        continue

                    rid = id(ref)
                    indent = "  " * depth
                    desc = describe(ref)
                    where = held_at(ref, tid)

                    nonlocal cycles
                    if rid in on_path:
                        cycles += 1
                        back_to = seen.get(tid, "?")
                        print(f"{indent}↺ CYCLE → back to {back_to}: {desc}{where}")
                        continue
                    if rid in seen:
                        print(f"{indent}↗ shared {seen[rid]}: {desc}{where}")
                        continue

                    lbl = label_for(ref)
                    print(f"{indent}{lbl} ← {desc}{where}")
                    shown += 1

                    if not is_uninteresting(ref):
                        walk(ref, depth + 1, on_path)

                if hidden:
                    print(f"{'  ' * depth}… +{hidden} more referrers (capped)")
            finally:
                on_path.discard(tid)

        _walker_codes = {
            walk.__code__, describe.__code__, held_at.__code__,
            label_for.__code__, is_uninteresting.__code__,
            should_skip_entirely.__code__, is_scheduler_noise.__code__,
        }

        rc = sys.getrefcount(ob) - 1
        print(f"--- Refgraph for {type(ob).__qualname__} "
              f"id={obj_id} refcount={rc} ---")
        label_for(ob)
        print(f"#1 ROOT {type(ob).__module__}.{type(ob).__qualname__}")
        walk(ob, 1, set())
        print(f"--- {len(seen)} nodes, {cycles} cycle edge(s), "
              f"{len(truncated)} truncation(s) ---")
        for t in truncated[:5]:
            print(f"    truncated: {t}")

        # ---------- frame-local clearing (original behaviour) ----------
        active_frames: set[types.FrameType] = set()
        for task in asyncio.all_tasks():
            coro = getattr(task, "_coro", None)
            while coro is not None:
                frame = getattr(coro, "cr_frame", None)
                if frame is not None:
                    active_frames.add(frame)
                coro = getattr(coro, "cr_await", None)

        for frame_obj in gc.get_referrers(ob):
            if not isinstance(frame_obj, types.FrameType):
                continue
            if module_filter and module_filter not in frame_obj.f_code.co_filename:
                continue
            if frame_obj in active_frames:
                continue
            if frame_obj.f_code in _walker_codes or frame_obj.f_code is own_code:
                continue
            try:
                for var_name, var_value in frame_obj.f_locals.items():
                    if id(var_value) == obj_id:
                        print(f"Clearing frame {frame_obj.f_code.co_name}:{frame_obj.f_lineno} var={var_name}")
                        frame_obj.f_locals[var_name] = None
                        destroyed += 1
                        break
            except Exception as e:
                print(f"Error nuking frame: {str(e)}")
        return destroyed