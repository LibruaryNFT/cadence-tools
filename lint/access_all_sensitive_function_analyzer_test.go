/*
 * Cadence lint - The Cadence linter
 *
 * Copyright Flow Foundation
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package lint_test

import (
	"testing"

	"github.com/onflow/cadence/tools/analysis"
	"github.com/stretchr/testify/require"

	"github.com/onflow/cadence-tools/lint"
)

func TestAccessAllSensitiveFunctionAnalyzer(t *testing.T) {

	t.Parallel()

	t.Run("access(all) withdraw in resource", func(t *testing.T) {

		t.Parallel()

		diagnostics := testAnalyzers(t,
			`
              access(all) contract Test {
                  access(all) resource Vault {
                      access(all) fun withdraw(): @Vault {
                          return <-create Vault()
                      }
                      init() {}
                  }
                  init() {}
              }
            `,
			lint.AccessAllSensitiveFunctionAnalyzer,
		)

		require.Equal(t, 1, len(diagnostics))
		require.Equal(t, lint.SecurityCategory, diagnostics[0].Category)
		require.Contains(t, diagnostics[0].Message, "withdraw")
		require.Contains(t, diagnostics[0].Message, "access(all)")
		require.Contains(t, diagnostics[0].SecondaryMessage, "entitlement")
	})

	t.Run("access(all) deposit in resource", func(t *testing.T) {

		t.Parallel()

		diagnostics := testAnalyzers(t,
			`
              access(all) contract Test {
                  access(all) resource Vault {
                      access(all) fun deposit() {}
                      init() {}
                  }
                  init() {}
              }
            `,
			lint.AccessAllSensitiveFunctionAnalyzer,
		)

		require.Equal(t, 1, len(diagnostics))
		require.Equal(t, lint.SecurityCategory, diagnostics[0].Category)
		require.Contains(t, diagnostics[0].Message, "deposit")
	})

	t.Run("access(all) mint in contract", func(t *testing.T) {

		t.Parallel()

		diagnostics := testAnalyzers(t,
			`
              access(all) contract Test {
                  access(all) fun mint() {}
                  init() {}
              }
            `,
			lint.AccessAllSensitiveFunctionAnalyzer,
		)

		require.Equal(t, 1, len(diagnostics))
		require.Equal(t, lint.SecurityCategory, diagnostics[0].Category)
		require.Contains(t, diagnostics[0].Message, "mint")
		require.Contains(t, diagnostics[0].Message, "contract")
	})

	t.Run("access(all) burn in contract", func(t *testing.T) {

		t.Parallel()

		diagnostics := testAnalyzers(t,
			`
              access(all) contract Test {
                  access(all) fun burn() {}
                  init() {}
              }
            `,
			lint.AccessAllSensitiveFunctionAnalyzer,
		)

		require.Equal(t, 1, len(diagnostics))
		require.Contains(t, diagnostics[0].Message, "burn")
	})

	t.Run("access(all) destroy in resource", func(t *testing.T) {

		t.Parallel()

		diagnostics := testAnalyzers(t,
			`
              access(all) contract Test {
                  access(all) resource R {
                      access(all) fun destroy() {}
                      init() {}
                  }
                  init() {}
              }
            `,
			lint.AccessAllSensitiveFunctionAnalyzer,
		)

		require.Equal(t, 1, len(diagnostics))
		require.Contains(t, diagnostics[0].Message, "destroy")
	})

	// Negative test cases

	t.Run("entitlement-gated withdraw", func(t *testing.T) {

		t.Parallel()

		diagnostics := testAnalyzers(t,
			`
              access(all) contract Test {
                  access(all) entitlement Withdraw

                  access(all) resource Vault {
                      access(Withdraw) fun withdraw() {}
                      init() {}
                  }
                  init() {}
              }
            `,
			lint.AccessAllSensitiveFunctionAnalyzer,
		)

		require.Equal(
			t,
			[]analysis.Diagnostic(nil),
			diagnostics,
		)
	})

	t.Run("access(self) sensitive function", func(t *testing.T) {

		t.Parallel()

		diagnostics := testAnalyzers(t,
			`
              access(all) contract Test {
                  access(all) resource Vault {
                      access(self) fun withdraw() {}
                      init() {}
                  }
                  init() {}
              }
            `,
			lint.AccessAllSensitiveFunctionAnalyzer,
		)

		require.Equal(
			t,
			[]analysis.Diagnostic(nil),
			diagnostics,
		)
	})

	t.Run("access(contract) sensitive function", func(t *testing.T) {

		t.Parallel()

		diagnostics := testAnalyzers(t,
			`
              access(all) contract Test {
                  access(contract) fun mint() {}
                  init() {}
              }
            `,
			lint.AccessAllSensitiveFunctionAnalyzer,
		)

		require.Equal(
			t,
			[]analysis.Diagnostic(nil),
			diagnostics,
		)
	})

	t.Run("access(all) non-sensitive function", func(t *testing.T) {

		t.Parallel()

		diagnostics := testAnalyzers(t,
			`
              access(all) contract Test {
                  access(all) resource Vault {
                      access(all) fun getBalance(): UFix64 {
                          return 0.0
                      }
                      init() {}
                  }
                  init() {}
              }
            `,
			lint.AccessAllSensitiveFunctionAnalyzer,
		)

		require.Equal(
			t,
			[]analysis.Diagnostic(nil),
			diagnostics,
		)
	})

	t.Run("sensitive function in struct", func(t *testing.T) {

		t.Parallel()

		diagnostics := testAnalyzers(t,
			`
              access(all) contract Test {
                  access(all) struct S {
                      access(all) fun withdraw() {}
                  }
                  init() {}
              }
            `,
			lint.AccessAllSensitiveFunctionAnalyzer,
		)

		require.Equal(
			t,
			[]analysis.Diagnostic(nil),
			diagnostics,
		)
	})
}
