pipeline {
    agent any

    options {
        timestamps()
        timeout(time: 20, unit: 'MINUTES')
        disableConcurrentBuilds()
        buildDiscarder(logRotator(numToKeepStr: '15'))
    }

    environment {
        APP_NAME           = 'devsecops-release-gate-api'
        DOCKER_REGISTRY    = 'docker.io'
        IMAGE_REPO         = 'your-username/devsecops-release-gate-api'
        MAX_CRITICAL_VULNS = '0'
        MAX_HIGH_VULNS     = '5'
    }

    stages {
        stage('1. Checkout & Metadata') {
            steps {
                checkout scm
                script {
                    env.GIT_SHORT_SHA = sh(script: 'git rev-parse --short HEAD', returnStdout: true).trim()
                    env.IMAGE_TAG     = "${env.IMAGE_REPO}:${env.GIT_SHORT_SHA}-${env.BUILD_NUMBER}"
                }
                echo "Building ${env.IMAGE_TAG} on branch ${env.BRANCH_NAME ?: 'local'}"
            }
        }

        stage('2. Lint & Static Analysis') {
            steps {
                sh '''
                    python3 -m pip install --quiet -r requirements.txt
                    flake8 app/ tests/ --max-line-length=120
                '''
            }
        }

        stage('3. Automated Unit & Policy Tests') {
            steps {
                sh '''
                    mkdir -p test-results
                    PYTHONPATH=. pytest -v --junitxml=test-results/junit.xml tests/
                '''
            }
            post {
                always {
                    junit allowEmptyResults: true, testResults: 'test-results/junit.xml'
                }
            }
        }

        stage('4. Docker Image Build') {
            steps {
                sh 'docker build -t "${IMAGE_TAG}" -t "${IMAGE_REPO}:latest" .'
            }
        }

        stage('5. Trivy Security Scans & Policy Gate') {
            parallel {
                stage('Trivy Filesystem & IaC Scan') {
                    steps {
                        sh '''
                            trivy fs --config trivy.yaml --format json --output trivy-fs-report.json .
                            trivy fs --config trivy.yaml --format table .
                        '''
                    }
                }
                stage('Trivy Container Image Scan') {
                    steps {
                        sh '''
                            trivy image --config trivy.yaml --format json --output trivy-image-report.json "${IMAGE_TAG}"
                            trivy image --config trivy.yaml --format table "${IMAGE_TAG}"
                            PYTHONPATH=. python3 -m app.policy \
                                --report trivy-image-report.json \
                                --max-critical "${MAX_CRITICAL_VULNS}" \
                                --max-high "${MAX_HIGH_VULNS}"
                        '''
                    }
                }
            }
        }

        stage('6. Container Smoke Test') {
            steps {
                sh 'bash scripts/smoke_test.sh "${IMAGE_TAG}"'
            }
        }

        stage('7. Push Verified Image') {
            when {
                branch 'main'
            }
            steps {
                withCredentials([usernamePassword(credentialsId: 'docker-registry-creds', usernameVariable: 'REG_USER', passwordVariable: 'REG_PASS')]) {
                    sh '''
                        echo "$REG_PASS" | docker login "${DOCKER_REGISTRY}" -u "$REG_USER" --password-stdin
                        docker push "${IMAGE_TAG}"
                        docker push "${IMAGE_REPO}:latest"
                        docker logout "${DOCKER_REGISTRY}"
                    '''
                }
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: 'trivy-*.json, test-results/*.xml', allowEmptyArchive: true
            sh 'docker image prune -f || true'
        }
        success {
            echo "Pipeline PASSED: ${env.IMAGE_TAG} cleared tests, Trivy scans, and smoke checks."
        }
        failure {
            echo "Pipeline FAILED: inspect JUnit test results and Trivy JSON artifacts."
        }
    }
}
