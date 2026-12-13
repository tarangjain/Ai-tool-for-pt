"""Tests for the Docker sandbox command construction and result handling.

A fake runner stands in for the Docker CLI, so these run with no daemon present.
"""

from vajra.sandbox.docker_exec import (
    SandboxLimits,
    build_docker_command,
    docker_available,
    run_sandboxed,
)


def test_command_includes_hardening_flags():
    cmd = build_docker_command(
        "projectdiscovery/httpx:latest",
        ["-u", "https://app.example.com"],
        SandboxLimits(),
        name="vajra-test",
    )
    joined = " ".join(cmd)
    assert cmd[:4] == ["docker", "run", "--rm", "--name"]
    assert "--cap-drop" in cmd and "ALL" in cmd
    assert "no-new-privileges" in joined
    assert "--read-only" in cmd
    assert "--memory" in cmd and "--pids-limit" in cmd
    assert "--network" in cmd
    # tool image and its args come last, in order
    assert cmd[-3:] == ["projectdiscovery/httpx:latest", "-u", "https://app.example.com"]


def test_env_and_workdir_flags():
    cmd = build_docker_command(
        "img", ["run"], SandboxLimits(), name="n", env={"FOO": "bar"}, workdir="/work"
    )
    assert "-e" in cmd and "FOO=bar" in cmd
    assert "-w" in cmd and "/work" in cmd


def test_run_sandboxed_success_with_fake_runner():
    calls = []

    def fake_runner(argv, timeout):
        calls.append((list(argv), timeout))
        return 0, '{"url":"https://x"}\n', "", False

    res = run_sandboxed("img", ["-u", "https://x"], runner=fake_runner)
    assert res.ok is True
    assert res.exit_code == 0
    assert res.timed_out is False
    assert '"url"' in res.stdout
    assert calls[0][1] == SandboxLimits().timeout_s


def test_run_sandboxed_timeout_triggers_kill():
    killed = []

    def fake_runner(argv, timeout):
        return 124, "", "", True

    def fake_kill(argv, timeout):
        killed.append(list(argv))
        return 0, "", "", False

    res = run_sandboxed("img", ["x"], runner=fake_runner, kill_runner=fake_kill)
    assert res.timed_out is True
    assert res.ok is False
    # a docker kill was issued against the generated container name
    assert killed and killed[0][:2] == ["docker", "kill"]
    assert killed[0][2].startswith("vajra-")


def test_docker_available_true_and_false():
    assert docker_available(runner=lambda a, t: (0, "27.0.0", "", False)) is True
    assert docker_available(runner=lambda a, t: (1, "", "err", False)) is False
