// Black Duck SCA scan (Jenkins declarative pipeline)
//
// - Runs a pinned Detect jar verified against its SHA-256 instead of a piped remote script.
// - Store the server URL and API token as Jenkins credentials ('blackduck-url',
//   'blackduck-api-token'). They are exposed to Detect only as environment
//   variables, never as command-line arguments, and Jenkins masks them in logs.
// - Detect exits non-zero on policy violations of the listed severities.
// - Requires Java 11+ on the agent.

pipeline {
    agent any

    environment {
        // Telemetry off: Detect sends usage metrics to Google Analytics ("phone home") unless this is set
        BLACKDUCK_SKIP_PHONE_HOME = 'true'
        DETECT_VERSION = '11.5.1'
        DETECT_SHA256  = '340f6baa0697881e48c7b27b21db993f7b161388cca42add56cb8ca997568005'
        PROJECT_NAME    = "${env.JOB_NAME}"
        PROJECT_VERSION = "${env.BRANCH_NAME ?: 'main'}"
    }

    options {
        timeout(time: 1, unit: 'HOURS')
    }

    stages {
        stage('Fetch Detect') {
            steps {
                sh '''
                    curl -sSfL -o detect.jar \
                      "https://repo.blackduck.com/bds-integrations-release/com/blackduck/integration/detect/${DETECT_VERSION}/detect-${DETECT_VERSION}.jar"
                    echo "${DETECT_SHA256}  detect.jar" | sha256sum -c -
                '''
            }
        }

        stage('Black Duck Scan') {
            steps {
                withCredentials([
                    string(credentialsId: 'blackduck-url', variable: 'BLACKDUCK_URL'),
                    string(credentialsId: 'blackduck-api-token', variable: 'BLACKDUCK_API_TOKEN')
                ]) {
                    // Single-quoted so Groovy does not interpolate secrets into the script
                    sh '''
                        java -jar detect.jar \
                          --detect.project.name="$PROJECT_NAME" \
                          --detect.project.version.name="$PROJECT_VERSION" \
                          --detect.policy.check.fail.on.severities=BLOCKER,CRITICAL \
                          --detect.wait.for.results=true \
                          --detect.risk.report.pdf=true \
                          --detect.notices.report=true \
                          --detect.output.path=./blackduck-output
                    '''
                }
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: 'blackduck-output/**/*.pdf, blackduck-output/**/*.txt', allowEmptyArchive: true
        }
    }
}
