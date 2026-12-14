#!/usr/bin/env python3
"""Experimentos OSPF/BFD sobre instancias aisladas de Containerlab."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import contextlib
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import random
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import uuid

PROJECT = Path(__file__).resolve().parents[2]
LAB = PROJECT / "Laboratorio" / "Estudio_OSPF_BFD"
NODES = ("r1", "r2", "r3", "r4", "ha", "hb")
ROUTERS = NODES[:4]
TARGETS = {"r1": "10.173.104.2", "r4": "10.173.101.2"}
PRIMARY = {"r1": "10.173.12.2", "r4": "10.173.24.1"}
BACKUP = {"r1": "10.173.13.2", "r4": "10.173.34.1"}
DOCKER = ["/usr/bin/docker", "-H", "unix:///var/run/docker.sock"]
PROBE_ID = 17304
PROBE_PERIOD = 0.025
MAX_FAIL = 46.0
SEED = 1732412
ENV = dict(os.environ, PATH="/usr/sbin:/usr/bin:/sbin:/bin",
           DOCKER_HOST="unix:///var/run/docker.sock", TZ="UTC", LC_ALL="C")
ENV.pop("DOCKER_CONTEXT", None)


def clock():
    first = time.monotonic_ns()
    epoch = time.time_ns()
    last = time.monotonic_ns()
    return {"epoch_ns": epoch, "mono_ns": (first + last) // 2,
            "clock_span_ns": last - first}


def command(args, *, cwd=None, timeout=8, check=True):
    result = subprocess.run(args, cwd=cwd, env=ENV, timeout=timeout,
                            text=True, capture_output=True)
    if check and result.returncode:
        raise RuntimeError(f"{args!r} [{result.returncode}]: {result.stderr} {result.stdout}")
    return result


def save_json(path, data):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(data, stream, indent=2, ensure_ascii=False)
        stream.write("\n")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def wait_for(predicate, deadline, interval):
    while time.monotonic() < deadline:
        result = predicate()
        if result:
            return result
        time.sleep(interval)
    return None


class Journal:
    def __init__(self, path):
        self.file = path.open("x", encoding="utf-8", buffering=1)
        self.lock = threading.Lock()

    def write(self, kind, **fields):
        sample = {"event": kind, **clock(), **fields}
        with self.lock:
            self.file.write(json.dumps(sample, ensure_ascii=False) + "\n")
        return sample


class Experiment:
    def __init__(self, directory, case, config):
        self.out = directory
        self.case = case
        self.config = config
        self.name = "ob" + uuid.uuid4().hex[:14]
        self.work = Path(tempfile.mkdtemp(prefix=self.name + "-"))
        self.log = Journal(directory / "eventos.jsonl")
        self.nodes = {}
        self.children = {}
        self.stop_monitor = threading.Event()
        self.monitors = []
        self.fault_active = False
        self.started = False

    def node(self, name):
        return f"clab-{self.name}-{name}"

    def scoped(self, name, *args):
        pid, netns = self.nodes[name]
        if os.readlink(f"/proc/{pid}/ns/net") != netns:
            raise RuntimeError(f"El namespace de {name} cambió")
        return ["nsenter", "-t", str(pid), "-n", "--", *args]

    def vty(self, name, query, check=True):
        return command([*DOCKER, "exec", self.node(name), "vtysh", "-c", query],
                       check=check).stdout

    def stage(self):
        files = self.out / "config"
        files.mkdir()
        scenario = LAB / self.case["scenario"]
        topo = (LAB / "diamante.clab.yml").read_text().replace("ospfbfd-estudio", self.name)
        (files / "diamante.clab.yml").write_text(topo, encoding="utf-8")
        for source in [*scenario.iterdir(), LAB / "vtysh.conf",
                       LAB / "hosts.json", LAB / "escenarios.json"]:
            shutil.copy2(source, files / source.name)
        for path in files.iterdir():
            shutil.copy2(path, self.work / path.name)
        save_json(self.out / "intento.json", {
            **self.case, "lab": self.name, "start": datetime.now(timezone.utc).isoformat(),
            "files_sha256": {path.name: digest(path) for path in sorted(files.iterdir())},
            "script_sha256": digest(Path(__file__)), "sensor_sha256": digest(Path(__file__).with_name("sensor.py")),
            "icmp_id": PROBE_ID,
            "probe_period_s": PROBE_PERIOD, "timeout_failure_s": MAX_FAIL})

    def deploy(self):
        self.stage()
        for node in NODES:
            if command([*DOCKER, "inspect", self.node(node)], check=False).returncode == 0:
                raise RuntimeError("Nombre de laboratorio ocupado")
        if command([*DOCKER, "network", "inspect", self.name+"-mgmt"], check=False).returncode == 0:
            raise RuntimeError("Red de laboratorio ocupada")
        self.started = True
        result = command(["containerlab", "deploy", "--topo", "diamante.clab.yml"],
                         cwd=self.work, timeout=65, check=False)
        (self.out / "despliegue.log").write_text(result.stdout + result.stderr, encoding="utf-8")
        if result.returncode:
            raise RuntimeError("Containerlab no desplegó el YAML")
        local = os.readlink("/proc/self/ns/net")
        for node in NODES:
            data = json.loads(command([*DOCKER, "inspect", self.node(node)]).stdout)[0]
            pid = data["State"]["Pid"]
            namespace = os.readlink(f"/proc/{pid}/ns/net")
            if pid <= 1 or namespace == local or data["HostConfig"]["NetworkMode"] != "none":
                raise RuntimeError(f"Contenedor fuera del aislamiento previsto: {node}")
            self.nodes[node] = (pid, namespace)
        if len({ns for _, ns in self.nodes.values()}) != len(NODES):
            raise RuntimeError("Hay namespaces duplicados")
        save_json(self.out / "namespaces.json", self.nodes)
        hosts = json.loads((self.work / "hosts.json").read_text())
        for name, host in hosts.items():
            iface = host["interface"]
            command(self.scoped(name, "ip", "link", "set", iface, "up"))
            command(self.scoped(name, "ip", "address", "add", host["address"], "dev", iface))
            command(self.scoped(name, "ip", "route", "add", "default", "via", host["gateway"], "dev", iface))
        self.log.write("desplegado")

    def route(self, router):
        result = command(self.scoped(router, "ip", "-j", "route", "get", TARGETS[router]),
                         check=False)
        return json.loads(result.stdout)[0].get("gateway") if result.returncode == 0 else None

    def baseline(self):
        if not wait_for(lambda: all(self.route(r) == g for r, g in PRIMARY.items()),
                        time.monotonic() + 35, 0.3):
            return False
        for router in ROUTERS:
            neigh = self.vty(router, "show ip ospf neighbor")
            if len(re.findall(r"Full/", neigh)) != 2:
                return False
            if self.config["bfd"]:
                bfd = self.vty(router, "show bfd peers")
                if bfd.count("Status: up") != 2:
                    return False
        return True

    def snapshot(self, phase):
        result = {}
        for router in ROUTERS:
            queries = ("show ip ospf neighbor", "show ip ospf interface",
                       "show ip ospf route", "show ip route", "show watchfrr")
            if self.config["bfd"]:
                queries += ("show bfd peers",)
            outputs = {query: self.vty(router, query, check=False) for query in queries}
            outputs["ip link"] = command(self.scoped(router, "ip", "-br", "link")).stdout
            if phase == "antes":
                ospf = outputs["show ip ospf interface"]
                expected = f'Hello {self.config["hello"]}s, Dead {self.config["dead"]}s'
                active = [part for part in re.split(r"(?m)^(?=eth[123] is )", ospf)
                          if "Network Type POINTOPOINT" in part]
                if (len(active) != 2 or not all(expected in part for part in active)
                        or len(re.findall(r"Full/", outputs[queries[0]])) != 2):
                    raise RuntimeError(f"Parámetros OSPF inesperados en {router}")
                if self.config["bfd"]:
                    if outputs["show bfd peers"].count("Detection timeout: 900ms") != 2:
                        raise RuntimeError(f"BFD asimétrico o inactivo en {router}")
                elif re.search(r"\bbfdd\b", outputs["show watchfrr"]):
                    raise RuntimeError(f"bfdd activo en {router}")
            result[router] = outputs
        save_json(self.out / f"estado-{phase}.json", result)

    def background(self, name, args, combined=False):
        output = (self.out / f"{name}.log").open("x")
        try:
            child = subprocess.Popen(args, env=ENV, text=True, stdout=output,
                                     stderr=subprocess.STDOUT if combined else output,
                                     start_new_session=True)
        finally:
            output.close()
        self.children[name] = child
        return child

    def start_probes(self):
        self.background("tcpdump-ha", self.scoped(
            "ha", "tcpdump", "-U", "-n", "-B", "4096", "-i", "eth1", "-w",
            str(self.out / "sondas.pcap"), "icmp and host 10.173.104.2"))
        self.background("tshark-r1", self.scoped(
            "r1", "tshark", "-n", "-q", "-f", "ip proto 89 or udp port 3784",
            "-i", "eth1", "-i", "eth2", "-F", "pcapng", "-w", str(self.out / "control.pcapng")))
        for node in TARGETS:
            self.background(f"netlink-{node}", self.scoped(node, "ip", "-ts", "monitor", "route"))
        for cap_name, ready in (("tcpdump-ha", "listening on"), ("tshark-r1", "Capturing on")):
            path = self.out / f"{cap_name}.log"
            if not wait_for(lambda: ready.lower() in path.read_text(errors="replace").lower()
                            and self.children[cap_name].poll() is None,
                            time.monotonic() + 5, 0.08):
                raise RuntimeError(f"Captura no iniciada: {cap_name}: {path.read_text()}")
        sensor = str(Path(__file__).with_name("sensor.py"))
        for name, node, mode in (("sondas-mono","ha","probe"),
                                 ("control-mono","r1","control")):
            self.background(name, self.scoped(node,"/usr/bin/python3","-I",sensor,mode))
            path = self.out / f"{name}.log"
            if not wait_for(lambda: '"kind":"ready"' in path.read_text(errors="replace")
                            and self.children[name].poll() is None,
                            time.monotonic()+4, .05):
                raise RuntimeError(f"El sensor {name} no inició: {path.read_text()}")
        self.log.write("sondas_iniciadas", id=PROBE_ID)
        self.start_monitor("recursos", self.resource_sample, 1.0)

    def resource_sample(self):
        memory = {}
        for line in Path("/proc/meminfo").read_text().splitlines():
            key, value = line.split(":", 1)
            if key in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree"):
                memory[key] = int(value.split()[0]) * 1024
        cpu = tuple(map(int, Path("/proc/stat").read_text().splitlines()[0].split()[1:9]))
        self.log.write("recursos", cpu_jiffies=cpu, memoria_bytes=memory)

    def start_monitor(self, name, fn, period):
        def loop():
            while not self.stop_monitor.is_set():
                start = time.monotonic()
                try:
                    fn()
                except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as err:
                    self.log.write("error_monitor", monitor=name, error=str(err))
                self.stop_monitor.wait(max(0.0, period - (time.monotonic() - start)))

        worker = threading.Thread(target=loop, name=name, daemon=True)
        worker.start()
        self.monitors.append(worker)

    def sample_fib(self, router):
        start = clock()
        via = self.route(router)
        self.log.write("fib_muestra", router=router, via=via, inicio=start)

    def sample_rib(self, router):
        start = clock()
        prefix = TARGETS[router].rsplit(".", 1)[0] + ".0/24"
        table = self.vty(router, "show ip route ospf")
        candidates = [line.strip() for line in table.splitlines() if prefix in line]
        self.log.write("rib_muestra", router=router, prefix=prefix,
                       selected=candidates, inicio=start)

    def sample_detection(self, router):
        start = clock()
        if self.config["bfd"] and self.case["failure"] == "silent":
            peer = "10.173.12.2" if router=="r1" else "10.173.12.1"
            raw = self.vty(router,"show bfd peers")
            chunks = re.split(r"(?m)^\s*peer ",raw)
            matched = next((part for part in chunks[1:] if part.startswith(peer+" ")), "")
            up = "Status: up" in matched
        else:
            peer = "2.2.2.2" if router=="r1" else "1.1.1.1"
            raw = self.vty(router,"show ip ospf neighbor")
            matched = next((line for line in raw.splitlines()
                            if line.strip().startswith(peer+" ")), "")
            up = "Full/" in matched
        self.log.write("deteccion_muestra", router=router, peer=peer,
                       up=up, evidencia=matched, inicio=start)

    def fault_command(self, router, tool):
        start = self.log.write("comando_falla_inicio", router=router, comando=tool)
        result = command(self.scoped(router, *tool), check=False, timeout=4)
        end = self.log.write("comando_falla_fin", router=router, comando=tool,
                             rc=result.returncode, salida=result.stdout, error=result.stderr)
        return start, end, result.returncode

    def inject(self):
        self.fault_active = True
        if self.case["failure"] == "carrier":
            result = [self.fault_command("r1", ["ip", "link", "set", "eth1", "down"])]
        else:
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = [pool.submit(self.fault_command, node,
                           ["tc", "qdisc", "add", "dev", "eth1", "root", "netem", "loss", "100%"])
                           for node in ("r1", "r2")]
                result = [job.result() for job in results]
        if any(rc for _, _, rc in result):
            raise RuntimeError("La inyección devolvió un error")
        start = min(lower["epoch_ns"] for lower, _, _ in result)
        end = max(upper["epoch_ns"] for _, upper, _ in result)
        lo_mono = min(lower["mono_ns"] for lower, _, _ in result)
        hi_mono = max(upper["mono_ns"] for _, upper, _ in result)
        self.log.write("falla_aplicada", lower_epoch_ns=start, upper_epoch_ns=end,
                       lower_mono_ns=lo_mono, upper_mono_ns=hi_mono)
        both = {}
        for router in ("r1", "r2"):
            cmd = command(self.scoped(router, "ip", "-j", "link", "show", "eth1"))
            state = json.loads(cmd.stdout)[0]
            flags = set(state["flags"])
            both[router] = state
            if self.case["failure"] == "silent":
                if not {"UP", "LOWER_UP"} <= flags:
                    raise RuntimeError(f"La falla silenciosa alteró el carrier de {router}")
                qdisc = command(self.scoped(router, "tc", "-s", "qdisc", "show", "dev", "eth1")).stdout
                self.log.write("qdisc", router=router, output=qdisc)
                if "loss 100%" not in qdisc:
                    raise RuntimeError(f"netem no verificado en {router}")
            else:
                if "LOWER_UP" in flags or (router == "r1" and "UP" in flags):
                    raise RuntimeError(f"Caída esperada no visible en {router}")
        self.log.write("estado_enlace_en_falla", interfaces=both)

    def restore(self):
        if not self.fault_active:
            return
        self.log.write("restauracion_inicio")
        if self.case["failure"] == "carrier":
            result = command(self.scoped("r1", "ip", "link", "set", "eth1", "up"), check=False)
            codes = [result.returncode]
        else:
            codes = [command(self.scoped(node, "tc", "qdisc", "del", "dev", "eth1", "root"),
                             check=False).returncode for node in ("r1", "r2")]
        self.log.write("restauracion_fin", codigos=codes)
        if all(code == 0 for code in codes):
            self.fault_active = False

    def measure(self):
        self.deploy()
        if not wait_for(self.baseline, time.monotonic() + 45, 0.35):
            raise RuntimeError("El estado inicial no converge")
        self.snapshot("antes")
        self.start_probes()
        for router in TARGETS:
            self.start_monitor("fib-"+router, lambda router=router: self.sample_fib(router), 0.075)
            self.start_monitor("rib-"+router, lambda router=router: self.sample_rib(router), 0.28)
        for router in ("r1","r2"):
            self.start_monitor("deteccion-"+router,
                               lambda router=router:self.sample_detection(router),.15)
        time.sleep(self.case["dwell_s"])
        if any(child.poll() is not None for child in self.children.values()):
            raise RuntimeError("Una sonda terminó antes de la falla")
        self.inject()
        deadline = time.monotonic() + MAX_FAIL
        alternate = wait_for(lambda: all(self.route(r) == g for r, g in BACKUP.items()),
                             deadline, 0.09)
        self.log.write("respaldo_confirmado" if alternate else "limite_sin_respaldo")
        self.snapshot("durante")
        if alternate:
            time.sleep(2.3)
        self.restore()
        if self.fault_active or not wait_for(self.baseline, time.monotonic() + 45, 0.45):
            raise RuntimeError("La ruta original o sus adyacencias no se restauraron")
        self.log.write("principal_restaurada")
        self.snapshot("despues")
        time.sleep(1.0)
        if any(self.children[name].poll() is not None for name in ("sondas-mono","control-mono","tcpdump-ha","tshark-r1")):
            raise RuntimeError("Un instrumento terminó antes de cerrar la observación")
        return {"status": "complete", "alternate": bool(alternate)}

    def close(self):
        self.stop_monitor.set()
        for monitor in self.monitors:
            monitor.join(9)
        errors = []
        if self.fault_active:
            with contextlib.suppress(Exception):
                self.restore()
        for name, child in reversed(tuple(self.children.items())):
            if name == "tshark-r1" and "sondas-mono" in self.children:
                time.sleep(1.1)  # Drena los últimos bloques pendientes de libpcap.
            if child.poll() is None:
                child.send_signal(signal.SIGINT)
            try:
                rc = child.wait(timeout=6)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=4)
                errors.append(f"{name}: finalización forzada")
            else:
                self.log.write("proceso_fin", proceso=name, rc=rc)
        if self.started:
            for router in ROUTERS:
                result = command([*DOCKER, "logs", "--timestamps", self.node(router)], check=False)
                (self.out / f"{router}-frr.log").write_text(result.stdout + result.stderr, encoding="utf-8")
            result = command(["containerlab", "destroy", "--topo", "diamante.clab.yml",
                              "--cleanup"], cwd=self.work, timeout=60, check=False)
            (self.out / "retiro.log").write_text(result.stdout + result.stderr, encoding="utf-8")
            if result.returncode:
                errors.append("Containerlab devolvió un error al retirar el YAML")
            for node in NODES:
                if command([*DOCKER, "inspect", self.node(node)], check=False).returncode == 0:
                    errors.append("Contenedor presente: " + self.node(node))
            if command([*DOCKER, "network", "inspect", self.name+"-mgmt"], check=False).returncode == 0:
                errors.append("Red presente: " + self.name+"-mgmt")
        self.log.write("retiro", errores=errors)
        self.log.file.close()
        if not errors:
            shutil.rmtree(self.work)
        return errors


def load_plan(out, phase, repetitions):
    path = out / "plan.json"
    if path.exists():
        return json.loads(path.read_text())
    rand = random.Random(SEED + (phase == "piloto"))
    settings = json.loads((LAB / "escenarios.json").read_text())
    cells = [(s, f) for s in settings for f in ("carrier", "silent")]
    phases = {key: rand.sample(range(repetitions), repetitions) for key in cells}
    plan = []
    for block in range(1, repetitions + 1):
        rand.shuffle(cells)
        for order, (scenario, failure) in enumerate(cells, 1):
            phase_offset = (phases[(scenario, failure)][block-1] + rand.random()) / repetitions
            plan.append({"block": block, "order": order, "scenario": scenario, "failure": failure,
                         "dwell_s": 3.7 + phase_offset * settings[scenario]["hello"],
                         "slot_id": f"{phase}-{block:02d}-{scenario}-{failure}"})
    save_json(path, plan)
    return plan


def stop(_signum, _frame):
    raise KeyboardInterrupt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("piloto", "definitiva"))
    parser.add_argument("--serie", default="v1")
    parser.add_argument("--hasta", type=int, help="Detener después de validar N casillas")
    args = parser.parse_args()
    if os.geteuid() != 0 or not re.fullmatch(r"[a-zA-Z0-9_-]+", args.serie):
        parser.error("Se requiere root de Ubuntu y un identificador de serie simple")
    signal.signal(signal.SIGTERM, stop)
    out = PROJECT / "Datos" / "Estudio_OSPF_BFD" / args.phase / args.serie
    out.mkdir(parents=True, exist_ok=True)
    with open("/run/lock/telecom-ospfbfd-estudio.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        command([*DOCKER, "info", "--format", "{{.DockerRootDir}}"])
        plan = load_plan(out, args.phase, 2 if args.phase == "piloto" else 10)
        settings = json.loads((LAB / "escenarios.json").read_text())
        completed = 0
        for case in plan:
            slot = out / case["slot_id"]
            slot.mkdir(exist_ok=True)
            attempts = sorted(slot.glob("intento-*"))
            if any((attempt / "fin.json").exists() and
                   json.loads((attempt / "fin.json").read_text())["status"] == "complete"
                   and not (attempt / "incidencia_analisis.json").exists()
                   for attempt in attempts):
                completed += 1
                continue
            for _ in range(2):
                attempt = slot / f"intento-{len(list(slot.glob('intento-*'))) + 1:02d}"
                attempt.mkdir()
                print(f"INICIO {case['slot_id']} {attempt.name}", flush=True)
                experiment = Experiment(attempt, case, settings[case["scenario"]])
                interrupted = False
                try:
                    outcome = experiment.measure()
                except KeyboardInterrupt:
                    interrupted = True
                    outcome = {"status": "interrupted"}
                except Exception as err:
                    outcome = {"status": "technical_error", "error": repr(err)}
                try:
                    errors = experiment.close()
                except Exception as err:
                    errors = [repr(err)]
                if errors:
                    outcome.update(status="cleanup_error", errors=errors, lab=experiment.name,
                                   work=str(experiment.work))
                save_json(attempt / "fin.json", outcome)
                print(f"FIN {case['slot_id']} {outcome}", flush=True)
                if interrupted or errors:
                    return 2
                if outcome["status"] == "complete":
                    completed += 1
                    break
            else:
                return 3
            if args.hasta and completed >= args.hasta:
                break
        print(f"CASILLAS COMPLETAS: {completed}/{len(plan)}", flush=True)
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
