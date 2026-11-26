# Kubernetes and Helm read-only discovery cookbook

Pass `--context <read-only context>` on every command. Never change the current context of the user's kubeconfig (`kubectl config use-context` affects every terminal they have open).

## Cluster

```bash
kubectl --context <ctx> version
kubectl --context <ctx> get nodes -o wide
kubectl --context <ctx> get namespaces
kubectl --context <ctx> api-resources --namespaced=true -o name
kubectl --context <ctx> auth can-i --list -n <ns>          # what this identity may do
```

## Workloads

```bash
kubectl --context <ctx> -n <ns> get deploy,sts,ds,cronjob -o wide
kubectl --context <ctx> -n <ns> describe deploy <name>
kubectl --context <ctx> -n <ns> get pods -o wide
kubectl --context <ctx> -n <ns> get deploy <name> -o jsonpath='{.spec.template.spec.containers[*].image}'
kubectl --context <ctx> -n <ns> get deploy <name> -o jsonpath='{.spec.template.spec.securityContext}{"\n"}{.spec.template.spec.containers[*].securityContext}'
kubectl --context <ctx> -n <ns> rollout status deploy/<name>
kubectl --context <ctx> -n <ns> rollout history deploy/<name>
kubectl --context <ctx> -n <ns> get hpa,pdb
kubectl --context <ctx> -n <ns> top pods
kubectl --context <ctx> -n <ns> get events --sort-by=.lastTimestamp | tail -30
```

## Exposure

```bash
kubectl --context <ctx> get svc -A --field-selector spec.type=LoadBalancer
kubectl --context <ctx> get ingress -A
kubectl --context <ctx> -n <ns> get networkpolicy
kubectl --context <ctx> -n <ns> describe ingress <name>
```

## Identity

```bash
kubectl --context <ctx> get clusterrolebindings -o custom-columns=NAME:.metadata.name,ROLE:.roleRef.name,SUBJECTS:.subjects[*].name
kubectl --context <ctx> -n <ns> get rolebindings,serviceaccounts
kubectl --context <ctx> -n <ns> get sa <name> -o jsonpath='{.metadata.annotations}'    # IRSA / workload identity role
```

## Secrets: existence only

```bash
kubectl --context <ctx> -n <ns> get secrets                      # names and types
kubectl --context <ctx> -n <ns> describe secret <name>            # keys and sizes, never values
kubectl --context <ctx> -n <ns> get externalsecrets,sealedsecrets
```

Any output format on a Secret (`-o yaml`, `-o json`, jsonpath, templates) prints its values and is refused.

## Helm

```bash
helm --kube-context <ctx> list -A
helm --kube-context <ctx> -n <ns> status <release>
helm --kube-context <ctx> -n <ns> history <release>
helm --kube-context <ctx> -n <ns> get notes <release>
helm template <release> <chart> -f values.yaml            # local render from the repository
helm lint <chart>
```

`helm get values`, `helm get manifest` and `helm get all` return whatever secrets the release was installed with and are refused. Compare the chart and values in the repository instead, or use `kubectl diff -f <rendered manifests>` for drift.

## Off limits

`exec`, `attach`, `port-forward`, `proxy`, `cp`, `debug`, `logs` on production workloads when they may carry personal data, and every mutating verb. If the question cannot be answered without one of these, record it as an unknown and ask.
