# Security Policy

Please note this is not the official security document for
MaraDNS.  The official document is here:

>https://samboy.github.io/MaraDNS/webpage/security.html

## Supported Versions

This is a list of all versions with no known security issues

| Version  | Branch             |
| -------- | ------------------ |
| 3.5.0039 | Stable             |

All previous versions (1.0 to 3.4) are unsupported.  

# Security bug reports I will accept

In this day and age of AI-assisted security reports, I have gotten
a number of poorly made security reports. That in mind, if sending a
security bug report, some guidelines:

* **A patch is mandatory**  I will *not* accept security reports unless
  they include a patch to fix the issue.
* Issues with anything besides `askmara`, `MaraDNS`, `Deadwood`, 
  `blockHashMake`, `blockHashRead`, `lunacy`, or `coLunacyDNS` 
  will be ignored.
* If the attack requires sending 268,435,456 packets to spoof a reply, 
  this is a known weakness with the DNS protocol. These kinds of “attacks” 
  are rejected.  Likewise, it’s not a valid security report if that 
  268,435,456 number is reduced by changing `recurse_number_ports`. 
* If the attack requires sniffing DNS packets sent by Deadwood in transit, 
  this is another known weakness with the DNS protocol. 
* If the attack requires recursive_acl to have a value besides one of
  `127.0.0.0/8`, `192.168.`X`.0/24`, `172.`16-31`.0.0/16`, or `10.0.0.0/8`,
  the report will probably be rejected. Deadwood is designed to be run 
  on a closed network. Exception: Remote code execution (Note a remote 
  code execution exploit has never been found with MaraDNS or Deadwood). 
* I assume people using `coLunacyDNS` will only run scripts they understand 
  and trust. I will keep this in mind if I get a report about an untrusted 
  script.
* Reports of the form “an IP with permission to perform recursive
  queries can overload Deadwood by sending hundreds of specially crafted
  packets every minute” will be ignored, unless it’s a “packet
  of death” which completely stops the Deadwood/MaraDNS process from
  resolving. Deadwood assumes users on a local LAN with recursive rights
  are not going to try to shut down Deadwood with a continuous local
  DDOS attack.
* There are known issues with the DNS-over-TCP service in Deadwood;
  DNS-over-TCP is disabled by default in Deadwood, and the documentation
  says to not enable it.  Security issues with DNS-over-TCP in Deadwood 
  are of lower priority than other issues.
* I will accept any report (with the seven programs listed
  above) which reports a Valgrind warning (either a memory leak, or
  uninitialized/unallocated memory being accessed). Please provide a
  recipe for recreating the warning, and do provide a patch to remove
  the warning.

## Reporting a Vulnerability

For people with a security bug to report, post it here:

>https://github.com/samboy/MaraDNS/security/advisories

**Do not abuse this**  Using this feature to report anything *except*
a security issue will result in your account being blocked and, if
appropriate, reported and/or having the inappropriate report being
made public.

