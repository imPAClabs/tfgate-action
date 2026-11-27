# IaC kinds: recipes

How to produce each input `iac-kind` accepts, with a minimal GitHub and GitLab job for each. The
inputs, what each kind requires and refuses, and the server-version note are in the README's
[Other IaC kinds](../README.md#other-iac-kinds) section.

## CloudFormation template

The template (JSON or YAML) as it will be deployed, with the account and region it deploys to —
a template does not say where it goes, and rules that read account- or region-derived values need
it. Optional deploy-time parameter values come from the JSON list `aws cloudformation create-stack
--parameters` reads; NoEcho values travel in that file, so the action's own messages never quote it
(the server's report can: see the README's "What is printed").

Findings are anchored to the line declaring the resource's logical ID under `Resources`, when exactly
one line does; otherwise the finding still annotates, without a line. A finding on part of a
resource (an inline security group rule such as `WebSG/SecurityGroupIngress/0`, or a GuardDuty
detector's `Detector/detector`) is anchored to that resource's line the same way.

The gate judges the resources of the stack it is given: a nested stack (an
`AWS::CloudFormation::Stack` resource) is not expanded, and its resources are not judged. Gate each
nested stack's own template or change set separately.

```yaml
      - uses: imPAClabs/tfgate-action@v1
        with:
          api-url: https://yourstack.example.com
          pipeline-key: ${{ secrets.IMPAC_PIPELINE_KEY }}
          iac-kind: cloudformation-template
          iac-file: infra/stack.yaml
          cfn-parameters: infra/params.prod.json     # optional
          aws-account: '111122223333'
          aws-region: us-east-1
```

```yaml
cfn-gate:
  extends: .impac_tfgate
  variables:
    IMPAC_IAC_KIND: 'cloudformation-template'
    IMPAC_IAC_FILE: 'infra/stack.yaml'
    IMPAC_CFN_PARAMETERS: 'infra/params.prod.json'
    IMPAC_AWS_ACCOUNT: '111122223333'
    IMPAC_AWS_REGION: 'us-east-1'
```

## CloudFormation change set

What CloudFormation will actually do, with the values it resolved. Create the change set, then
describe it with property values:

```sh
aws cloudformation describe-change-set --stack-name my-stack --change-set-name my-change \
  --include-property-values --output json > changeset.json
```

A change set names its own stack ARN, so account, region and partition are optional; when given,
the server cross-checks them against the ARN and a mismatch is exit 2. Locally the action takes one
describe document or several pages of it concatenated in order, and checks that each is JSON.
`cfn-parameters` is refused: a change set
already carries the values CloudFormation resolved. Findings are not anchored to lines (a change set
has no source file).

```yaml
      - uses: imPAClabs/tfgate-action@v1
        with:
          api-url: https://yourstack.example.com
          pipeline-key: ${{ secrets.IMPAC_PIPELINE_KEY }}
          iac-kind: cloudformation-change-set
          iac-file: changeset.json
```

```yaml
cfn-changeset-gate:
  extends: .impac_tfgate
  needs: ['create-change-set']    # a job that wrote changeset.json as an artifact
  variables:
    IMPAC_IAC_KIND: 'cloudformation-change-set'
    IMPAC_IAC_FILE: 'changeset.json'
```

## Pulumi preview

Needs a server with Pulumi support.

```sh
pulumi preview --json > preview.json
```

```yaml
      - uses: imPAClabs/tfgate-action@v1
        with:
          api-url: https://yourstack.example.com
          pipeline-key: ${{ secrets.IMPAC_PIPELINE_KEY }}
          iac-kind: pulumi-preview
          iac-file: preview.json
```

```yaml
pulumi-gate:
  extends: .impac_tfgate
  needs: ['pulumi-preview']
  variables:
    IMPAC_IAC_KIND: 'pulumi-preview'
    IMPAC_IAC_FILE: 'preview.json'
```

## Pulumi stack export

Needs a server with Pulumi support.

```sh
pulumi stack export > stack.json
```

```yaml
      - uses: imPAClabs/tfgate-action@v1
        with:
          api-url: https://yourstack.example.com
          pipeline-key: ${{ secrets.IMPAC_PIPELINE_KEY }}
          iac-kind: pulumi-stack
          iac-file: stack.json
```

```yaml
pulumi-stack-gate:
  extends: .impac_tfgate
  needs: ['pulumi-export']
  variables:
    IMPAC_IAC_KIND: 'pulumi-stack'
    IMPAC_IAC_FILE: 'stack.json'
```

The `aws-*` inputs and `cfn-parameters` are refused for both Pulumi kinds. Pulumi findings are not
anchored to lines. Produce both files without `--show-secrets`: the file is uploaded to your
deployment as written, and Pulumi keeps secret values encrypted in it unless told otherwise.
