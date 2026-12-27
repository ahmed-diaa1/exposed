# exposed

A socket list is a wall of lines where two rows differ by eight characters and
mean completely different things:

```
tcp LISTEN 0 4096 127.0.0.1:5432 0.0.0.0:* users:(("postgres",pid=901,fd=4))
tcp LISTEN 0 4096 0.0.0.0:5432   0.0.0.0:* users:(("postgres",pid=901,fd=4))
```

The first is a database only this machine can reach. The second is a database
every network the machine is on can reach. Reading that off a
[boxtriage](https://github.com/ahmed-diaa1/boxtriage) bundle by eye is how the
second one gets missed.

exposed sorts the sockets by what they expose, pairs each one with whatever
firewall evidence the bundle holds, and says in every row what it cannot know.

## A real run

The bundle below was collected on the machine this was written on:

```
$ exposed /tmp/case.tar.gz
exposed 0.1.0
bundle  /tmp/case.tar.gz  host modal
firewall  nothing readable in this bundle
sockets   1  1 on every interface, 0 on one address, 0 loopback only

every interface
  tcp   *:8080                   agent-exec-serv    no firewall evidence in this bundle
        raw/sockets/ss-tulpn.txt:4

A socket on every interface is reachable from every network the host is on,
unless something in front of it filters it. This bundle cannot see that
something: routing, NAT and the network's own firewall are not in it.
```

One socket, on every interface, with no firewall evidence to go with it. That
is the honest answer for this bundle: the collector could not read a ruleset
(no `nft`, no `iptables`, no `ufw` on that host), so nothing here says whether
the socket is filtered, and the report does not pretend it does.

Every row carries `path inside the bundle : line in that file`, so the socket
can be checked where it was captured:

```
$ tar xzOf /tmp/case.tar.gz raw/sockets/ss-tulpn.txt | sed -n 4p
tcp LISTEN 0 4096 *:8080 *:* users:(("agent-exec-server",pid=1,fd=3))
```

## Three scopes, and what each one means

| scope | address | what it means |
| --- | --- | --- |
| `every interface` | `0.0.0.0`, `*`, `::` | the socket accepts connections on every network the host is on |
| `one address` | any other address | the socket is bound to one address; whether that address is reachable depends on the network it is on |
| `loopback only` | `127.0.0.0/8`, `::1` | only this host can reach it, whatever the firewall says |

They are printed in that order, because that is the order a reader cares about.

## What the firewall evidence adds

When the bundle holds a readable ruleset, exposed reads two things from it: the
default input policy (`-P INPUT DROP` for iptables, `policy drop` for nft,
`Default: deny (incoming)` for ufw), and any allow rule that names a port. That
is enough to turn a row into one of these:

```
the ruleset's default input is drop and no allow rule names this port
the ruleset has an allow rule naming this port
```

It is deliberately not enough to say "this port is filtered". A ruleset is a
program: interfaces, source addresses, connection state, rule order and jumps
all change what it does. Grepping for a port and declaring the host safe is the
kind of answer that reads well and is wrong.

## What it cannot know

- **Routing.** A host on a private network with a socket on `0.0.0.0` is not
  reachable from the internet unless something routes to it. The bundle does
  not contain the routing table's neighbours, the NAT in front of the host, or
  the network's own firewall.
- **What the process is.** `python3` listening on 8080 could be anything. The
  bundle has a pid and a name, not a judgement.
- **Whether a port should be open.** That is a question for whoever owns the
  host, and [boxpolicy](https://github.com/ahmed-diaa1/boxpolicy) is the tool
  for writing that answer down.

## Flags and exit codes

```
-json            machine readable report
-external-only   only the sockets that are not loopback only
-port N          only this port, repeatable
```

| exit | meaning |
| --- | --- |
| 0 | the report was produced |
| 2 | the bundle or the command line could not be read |

The exit code does not change when a socket is exposed. exposed does not know
what belongs on a host, and a tool that fails on "this box runs a web server"
gets switched off.

## The bundle is checked first

Every file is re-hashed against the manifest, and the manifest against the hash
recorded beside it, before a line is read. A list of exposed ports built from a
bundle somebody edited can be made to leave one out:

```
$ exposed edited.tar.gz
exposed: edited.tar.gz is not intact: raw/sockets/ss-tulpn.txt was changed after collection
```

## Building and testing

```
go build -o exposed .
go test ./...
```

Standard library only. Go 1.22 or newer.

The tests build bundles the way boxtriage writes them and check what would
otherwise produce a confident, wrong answer: a tcp socket keeps its address,
port, pid and line, a udp socket is a socket too, `0.0.0.0`/`*`/`::` are every
interface while `127.0.0.1`/`127.0.0.53`/`::1` are loopback and a named address
is neither, IPv6 addresses parse out of their brackets, a socket list without
the process column still counts, an iptables default policy reaches the socket
note, an allow rule for a port is found, a ufw default is read, a loopback
socket says the firewall does not matter, a bundle with no ruleset says so,
sockets come out in exposure order, the filters narrow without dropping what
they were asked for, the JSON carries the line behind every socket, and a
bundle edited after collection is refused.

## Continuous integration

`ci.yml` runs `gofmt`, `go vet`, `go test` and a build. It sits outside
`.github/workflows/` because the token that publishes these repositories cannot
create workflow files, and GitHub rejects the whole push when one is included:

```
mkdir -p .github/workflows && git mv ci.yml .github/workflows/ci.yml
```

## License

MIT
