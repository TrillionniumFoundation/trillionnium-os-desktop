"""One current maintained full producer inside the admitted storage owner.

No saved build result constructs normal product authority. The actual updater
must perform its entire typed build and same-invocation publication itself.
"""

FULL_BINDING = None


def build_argv(spec):
    flags = [
        ("--aosp", spec["aosp"]),
        ("--engine", spec["engine"]),
        ("--work", spec["work"]),
        ("--out", spec["out"]),
        ("--linux-board", spec["linux_board"]),
        ("--rust-toolchain", spec["rust_toolchain"]),
        ("--ubuntu-apparmor-archive", spec["ubuntu_apparmor_archive"]),
    ]
    need(all(isinstance(value, str) and value.startswith("/") and "\0" not in value
             for _, value in flags), "full build requires every real admitted input path")
    argv = [spec["producer"]["path"], "--source", spec["repository"],
            "-j", str(spec["jobs"]), "complete-android17-r2-build"]
    for flag, value in flags:
        argv.extend([flag, value])
    for flag, field in (("--working-communication-fixtures", "working_communication_fixtures"),
                        ("--working-readonly-fixtures", "working_readonly_fixtures")):
        value = spec[field]
        if value is not None:
            need(isinstance(value, str) and value.startswith("/") and "\0" not in value,
                 "optional fixture must be a real admitted absolute path")
            argv.extend([flag, value])
    need(spec["publish_pocket4"] is True, "same-owner publication must be selected before the build")
    argv.append("--publish-pocket4")
    return argv


def admit_build(spec):
    need(spec["schema"] == "p4.current-full-normal-existing-volume-build.v1",
         "full producer specification schema differs")
    need(spec["inputs_ready"] is True and spec["pending_inputs"] == [],
         "WebView originals, resource budget or exact build pins remain pending")
    need(spec["source_head"] == SOURCE_HEAD and spec["source_tree"] == SOURCE_TREE
         and spec["package_release"] == PACKAGE_RELEASE,
         "full producer source/release is not the reviewed current checkpoint")
    need(spec["normal_seconds"] == 86400 and spec["nofile"] == 1048576
         and spec["free_floor_bytes"] == 128 * 1024**3,
         "original full-producer deadline/descriptor/floor differs")
    need(spec["workspace_path"] == MOUNT + "/" + spec["workspace_name"]
         and spec["work"] == spec["workspace_path"] + "/work"
         and spec["out"] == spec["workspace_path"] + "/out"
         and spec["tmp"] == spec["workspace_path"] + "/tmp",
         "full work/out/tmp are not the original fresh same-volume names")
    cpus = set(spec["unit_cpus"])
    need(cpus and set(spec["build_cpus"]) < cpus
         and spec["controller_cpu"] in cpus - set(spec["build_cpus"])
         and len(cpu_list(pathlib.Path("/sys/fs/cgroup/cpuset.cpus.effective").read_text()) - cpus) >= 2
         and type(spec["jobs"]) is int and 0 < spec["jobs"] <= max(1, len(spec["build_cpus"]) - 2),
         "full producer CPU budget does not preserve its controller and host allowance")
    need(spec["memory_max_bytes"] >= 32 * 1024**3 and spec["tasks_max"] >= 4096,
         "full producer resource plan is absent or below the reviewed base owner")
    need(len(spec["native22_original_inputs"]) == 52
         and len({pin["path"] for pin in spec["native22_original_inputs"]}) == 52,
         "complete original native22 lock roster required")
    for pin in spec["native22_original_inputs"]:
        need(all(path != NATIVE22_WORK_BASE and not path.startswith(NATIVE22_WORK_BASE + "/")
                 for path in (pin["path"], pin["resolved"])),
             "native22 input would be hidden by the proposed private bind")
    roles = spec["closed_public_inputs"]
    expected_roles = {
        "ubuntu_apparmor", "linux_board",
        "webview_recipe", "current_producer_receipt"}
    expected_paths = {"ubuntu_apparmor": spec["ubuntu_apparmor_archive"],
                      "linux_board": spec["linux_board"],
                      "webview_recipe": spec["repository"]
                          + "/android/production-android17-r2/webview-provider/SOURCE.json"}
    for role, field in (("communication_fixtures", "working_communication_fixtures"),
                        ("readonly_fixtures", "working_readonly_fixtures")):
        if spec[field] is not None:
            expected_roles.add(role)
            need(any(row["role"] == role and row["pin"]["path"] == spec[field] for row in roles),
                 "optional CLI fixture does not match its captured original pin")
    need({row["role"] for row in roles} == expected_roles and len(roles) == len(expected_roles),
        "full producer input roles differ from the reviewed fixed set")
    for row in roles:
        if row["role"] in expected_paths:
            need(row["pin"]["path"] == expected_paths[row["role"]],
                 "captured original file does not match its actual typed CLI/recipe input")
        fd, _ = hold(row["pin"]["path"], row["pin"])
        if row["role"] == "current_producer_receipt":
            receipt = strict_json(full_body(fd, 1024**2))
            need(receipt["schema"] == "p4.normal-producer-only-build-result.v1"
                 and receipt["head"] == SOURCE_HEAD and receipt["tree"] == SOURCE_TREE
                 and receipt["package_release"] == PACKAGE_RELEASE
                 and receipt["build_success"] is True and receipt["exit_code"] == 0
                 and receipt["source_clean_after"] is True and receipt["source_head_unchanged"] is True
                 and receipt["producer"]["sha256"] == spec["producer"]["sha256"] == PRODUCER_SHA
                 and receipt["producer"]["bytes"] == spec["producer"]["f9"][6],
                 "compiled current producer/source checkpoint comparison differs")
    need(len(spec["webview_originals"]) == 10
         and len({row["path"] for row in spec["webview_originals"]}) == 10,
         "ten real same-generation WebView originals are required")
    for row in spec["webview_originals"]:
        hold(row["path"], row)
    # The helper is a separate exact current root inode; it is not replaced here.
    helperfd, helper = hold(spec["native22_helper"]["path"], spec["native22_helper"])
    need(helper["sha256"] == spec["producer"]["sha256"]
         and helper["f9"][3:6] == [1, 0, 0]
         and helper["f9"][2] == stat.S_IFREG | 0o755,
         "current producer and canonical root helper are not one exact generation")
    programfd, program = hold(spec["producer"]["path"], spec["producer"])
    need(program["f9"][3:6] == [1, 1000, 1000]
         and program["f9"][2] == stat.S_IFREG | 0o500
         and os.pread(programfd, 6, 0) == b"\x7fELF\x02\x01",
         "actual current producer ELF custody differs")
    need(build_argv(spec) == spec["argv"], "full producer argv differs from fixed typed inputs")
    need(spec["environment"]["TMPDIR"] == spec["tmp"]
         and spec["environment"]["HOME"] == "/home/qq"
         and set(spec["environment"]) <= {
             "PATH", "LANG", "LC_ALL", "HOME", "USER", "LOGNAME", "TMPDIR",
             "RUSTC", "RUSTDOC", "RUSTFLAGS", "DROIDLOOM_GUARDIAN_IMAGE_PATH",
             "DROIDLOOM_GUARDIAN_IMAGE_BYTES", "DROIDLOOM_GUARDIAN_IMAGE_SHA256",
             "DROIDLOOM_GUARDIAN_IMAGE_F9"},
         "producer environment introduces an unreviewed output or code route")
    return programfd


def current_source_guard(spec):
    prefix = ["/usr/bin/sudo", "-n", "-H", "-u", "qq", "--",
              "/usr/bin/git", "--no-optional-locks", "-C", spec["repository"]]
    original, _, _ = run(prefix + ["rev-parse", "HEAD", "HEAD^{tree}"], 30)
    observed = original.decode().splitlines()
    dirty, _, _ = run(prefix + ["status", "--porcelain=v1", "--untracked-files=all"], 30)
    need(observed == [SOURCE_HEAD, SOURCE_TREE] and dirty == b"",
         "current producer source is not the exact reviewed clean checkpoint")
    return {"head": observed[0], "tree": observed[1], "clean": True}


def admit_predecessor(inputs):
    fd, pin = hold(inputs["completed_predecessor"]["path"], inputs["completed_predecessor"])
    prior = strict_json(full_body(fd, 4 * 1024**2))
    need(prior["schema"] == "p4-private-mm-original-existing-volume-owner.v1"
         and prior["success"] is True
         and prior["known_remaining_children"] == [] and prior["final_mount_rows"] == []
         and prior["input_bookends_equal"] is True
         and prior["original_route_bookends_equal"] is True
         and prior["introduced_nbd_module_removed"] is True
         and prior["nbd_after_descriptor_close"]["pid"] is None
         and prior["nbd_after_descriptor_close"]["size"] == 0,
         "last actual storage owner did not completely retire")
    need(all(row["pidfd_retired"] and row["process_group_retired"]
             for row in prior["commands"])
         and all(stage["cgroup_retirement"]["populated"] == 0
                 and stage["cgroup_retirement"]["observed_members"]
                     == stage["cgroup_retirement"]["observed_pidfds_retired"]
                 for stage in prior["private_stages"]),
         "last actual storage owner has an unretired command or original helper")
    retired = prior["remote_final"]["result"]
    need(retired["success"] is True and retired["all_original_children_retired"] is True
         and retired["input_bookends_equal"] is True
         and retired["raw_final"] == retired["retained_raw_f9"] == inputs["original_raw"]["f9"]
         and retired["superblock_after_close"]["superblock_sha256"]
             == inputs["original_raw"]["superblock_sha256"]
         and retired["superblock_after_close"]["state"] == 1
         and all(row["pidfd_retired"] and row["process_group_retired"]
                 for row in retired["commands"]),
         "last actual raw epoch does not match the exact retained clean inode")
    need(inputs["original_raw"]["f9"] == RAW_F9
         and inputs["original_raw"]["superblock_sha256"] == RAW_SUPERBLOCK_SHA,
         "fresh raw pins differ from the compiled candidate")
    R["completed_storage_predecessor"] = pin
    R["historical_result_used_as_normal_authority"] = False


def probe_native22_sudo_view(spec, binding):
    """Same user and sudo privilege route, before any full producer is born."""
    script = (
        "import os,json,stat,resource; p=" + repr(NATIVE22_WORK_BASE) + "; "
        "f=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);s=os.fstat(f);"
        "print(json.dumps({'uid':os.geteuid(),'namespace':os.readlink('/proc/self/ns/mnt'),"
        "'f5':[s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid],"
        "'names':os.listdir(f),'nofile':list(resource.getrlimit(resource.RLIMIT_NOFILE))}));"
        "os.close(f)"
    )
    python = next(pin["path"] for pin, _ in HELD if pin["resolved"] == PYTHON_PATH)
    # sudo -u qq would restore supplementary groups and could produce a false
    # positive. These are the actual NormalChild credential/cwd/affinity steps.
    drop = (
        "import os,sys,json,resource;"
        "os.sched_setaffinity(0,set(json.loads(sys.argv[1])));"
        "assert resource.getrlimit(resource.RLIMIT_NOFILE)==(1048576,1048576);"
        "os.setgroups([]);os.setresgid(1000,1000,1000);os.setresuid(1000,1000,1000);"
        "os.chdir(sys.argv[2]);"
        "assert os.geteuid()==1000 and os.getegid()==1000 and os.getgroups()==[];"
        "os.execve('/usr/bin/sudo',['/usr/bin/sudo','-n','--',sys.argv[3],"
        "'-I','-S','-B','-c',sys.argv[4]],json.loads(sys.argv[5]))"
    )
    body, _, _ = run([python, "-I", "-S", "-B", "-c", drop,
                      json.dumps(spec["build_cpus"]), spec["workspace_path"],
                      PYTHON_PATH, script, json.dumps(spec["environment"])], 30)
    actual = strict_json(body)
    need(actual["uid"] == 0 and actual["namespace"] == os.readlink("/proc/self/ns/mnt")
         and actual["f5"] == binding.backing_identity and actual["names"] == []
         and actual["nofile"] == [spec["nofile"], spec["nofile"]],
         "real sudo helper route lost the private original WORK_BASE or FD budget")
    binding.guard()
    return actual


def normal_build(spec, programfd, mountfd, ssh, channel, output):
    global CLEANING, FULL_BINDING
    volume_guard()
    old_names = sorted(os.listdir(mountfd))
    names = [spec["workspace_name"], spec["native22_fresh_name"]]
    need(len(old_names) <= 512 and len(set(names)) == 2
         and all(name not in old_names for name in names), "full run names are not fresh")
    old_nodes = {name: f9(os.stat(name, dir_fd=mountfd, follow_symlinks=False)) for name in old_names}
    workfd = tmpfd = None
    binding = Native22WorkBaseBinding(mountfd, spec)
    result = {"success": False, "normal_producer_spawned": False,
              "production_runtime_qualified": False, "reboot": False,
              "unbound_fixture_roles": [role for role, field in (
                  ("communication", "working_communication_fixtures"),
                  ("readonly_accounts", "working_readonly_fixtures")) if spec[field] is None],
              "new_names": [], "old_volume_children": old_nodes}
    R["normal_build"] = result
    first_stage = len(R.get("private_stages", []))
    try:
        workfd, worknode = new_dir(mountfd, spec["workspace_name"], mode=0o700, uid=1000, gid=1000)
        result["new_names"].append(spec["workspace_name"])
        tmpfd, _ = new_dir(workfd, "tmp", mode=0o700, uid=1000, gid=1000)
        need(not os.path.lexists(spec["work"]) and not os.path.lexists(spec["out"]),
             "full producer must create its own fresh independent work and output directories")
        # Binding and the privilege-route check both precede the sole producer birth.
        FULL_BINDING = binding
        result["native22_bind"] = binding.install()
        result["same_route_sudo_view"] = probe_native22_sudo_view(spec, binding)
        result["normal_producer_spawned"] = None
        stage = private_stage("FULL_NORMAL", spec, spec["argv"], programfd, 1000,
                              spec["workspace_path"], (), spec["normal_seconds"],
                              ssh, channel, output)
        result["normal_producer_spawned"] = "original_child" in stage
        result["stage"] = stage
        need(stage["success"] and stage["exit_code"] == 0,
             "original full normal producer did not complete its same-owner publication")
        # These are comparisons of the just-retired real child, never input authority.
        body, route_pin = copy_volume_report(pathlib.Path(spec["out"]) /
            "droidloom-complete-release-route.json", 64 * 1024**2, output, "FULL-NORMAL-ROUTE.json")
        route = strict_json(body)
        need(route["schema"] == "droidloom-complete-original-normal-route-v1"
             and route["original_source_restored"] is True
             and route["private_projection_retired"] is True
             and route["production_runtime_qualified"] is False,
             "actual normal source/secret retirement comparison differs")
        _, publication_pin = copy_volume_report(pathlib.Path(spec["out"]) /
            "normal-physical-publication/publication-result.json", 64 * 1024**2,
            output, "FULL-NORMAL-PUBLICATION.json")
        result["source_after"] = current_source_guard(spec)
        result.update(success=True, original_route_result=route_pin,
                      original_publication_result=publication_pin)
    finally:
        CLEANING = True
        # The wrapper may not unmount/disconnect the backing volume while this
        # bind survives. A failed retirement leaves NATIVE22_BIND_RETIRED false.
        errors = []
        stages = R.get("private_stages", [])[first_stage:]
        if stages:
            if len(stages) != 1 or stages[0]["stage"] != "FULL_NORMAL":
                errors.append("unexpected additional full producer stage")
            result["normal_producer_spawned"] = any("original_child" in stage for stage in stages)
        try:
            result["native22_bind_retirement"] = binding.retire()
        except BaseException:
            errors.append(traceback.format_exc())
            result["native22_bind_retirement"] = binding.record
        # install can fail after it created the fresh backing directory. It
        # remains an admitted new output, not an unexplained root mutation.
        if "backing_path" in binding.record:
            result["new_names"].append(spec["native22_fresh_name"])
        if binding.closed:
            FULL_BINDING = None
        for fd in (tmpfd, workfd):
            if fd is not None:
                try:
                    if fd == workfd:
                        inode_guard(spec["workspace_path"], workfd, worknode)
                except BaseException:
                    errors.append(traceback.format_exc())
                finally:
                    os.close(fd)
        try:
            for name, node in old_nodes.items():
                need(f9(os.stat(name, dir_fd=mountfd, follow_symlinks=False)) == node,
                     "previous original volume child changed: " + name)
            need(sorted(os.listdir(mountfd)) == sorted(old_names + result["new_names"]),
                 "full run changed an unadmitted volume-root name")
            result["old_volume_children_unchanged"] = True
        except BaseException:
            errors.append(traceback.format_exc())
        CLEANING = False
        if errors:
            result["success"] = False
            result["retirement_errors"] = errors
            raise RuntimeError("full producer retirement/comparison failed; see original phase records")
    return result


def copy_volume_report(path, maximum, output, name):
    """Copy exact small post-exit evidence; hold no output FD across umount."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NOATIME)
    try:
        node = f9(os.fstat(fd))
        need(stat.S_ISREG(node[2]) and node[3] == 1 and node[4] in (0, 1000, 65000)
             and not node[2] & 0o022, "retired full-product report custody differs")
        body = full_body(fd, maximum)
        need(node == f9(os.fstat(fd)) == f9(os.stat(path, follow_symlinks=False)),
             "retired full-product report changed")
        original = {"path": str(path), "f9": node, "bytes": len(body), "sha256": sha(body)}
        copy = save_private_output(output, name, body)
        need(copy["sha256"] == original["sha256"] and copy["bytes"] == original["bytes"],
             "exact retired report copy differs")
        return body, {"original": original, "audit_copy": copy,
                      "used_as_normal_authority": False}
    finally:
        os.close(fd)
