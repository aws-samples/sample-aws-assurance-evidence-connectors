# Bundled botocore model for `assurance`

This package bundles the Assurance service model that boto3 needs. Without
it on `AWS_DATA_PATH`, `boto3.client("assurance")` raises `UnknownServiceError`.

## Using it

```bash
export AWS_DATA_PATH="$(assurance-evidence-import-model-path)"   # before Python starts
python -c "import boto3; boto3.client('assurance', region_name='us-east-1',
    endpoint_url='https://assurance.us-east-1.api.aws'); print('ok')"
```

Use the command instead of writing the path by hand. It finds the model
wherever pip installed the package.

Two things must be right for a call to work:

- **`AWS_DATA_PATH` must be exported before the process starts.** botocore
  reads it once, when it is imported. Setting `os.environ` inside a script or
  a Lambda handler does nothing. For a Lambda, set the variable on the
  function definition.
- **`endpoint_url` is required.** The Assurance endpoint is
  `https://assurance.{region}.api.aws`. `AssuranceClient` in this package
  already supplies it.

## Operations covered

The model describes ten operations:

- Controls: `ListControlGroups`, `ListControls`
- Comments: `ListComments`, `BatchGetComment`, `CreateComment`
- Evidence: `PutEvidence`, `UpdateEvidence`, `GetEvidence`
- Assessments: `StartAssessment`, `GetAssessment`

The library calls eight of them. `CreateComment` is used only by the live
end-to-end tests, to seed a comment; `GetAssessment` is there so you can read
an assessment's outcome while troubleshooting. No operation that deletes
anything is described, so a client built from this model cannot make one.

Requires `botocore >= 1.36`.
