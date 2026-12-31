# heartbeat

Fix 11 of the home lab threat model: something outside the house notices when the
lab goes quiet. Every five minutes, while Prometheus and Grafana answer locally,
monitoring writes one data point to CloudWatch (`Lab/Heartbeat`, `Beat`,
`Host=monitoring`) through IAM Roles Anywhere with its lab CA certificate. The lab
account's Terraform (`terraform/stacks/lab/heartbeat.tf`) holds the role (`cloudwatch:PutMetricData` in that
namespace only), its own Roles Anywhere profile, an SNS topic with an email
subscription, and the alarm `lab-heartbeat-missing`: no data point for 15 minutes
→ email; data again → an OK email.

It catches what the lab's own alerts can't: monitoring, the network, or the house's
power or internet down. Test: `systemctl stop lab-heartbeat.timer` on monitoring,
wait 15–20 minutes for the email, start it again.
