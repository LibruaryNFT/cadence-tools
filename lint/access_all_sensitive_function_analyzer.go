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

package lint

import (
	"fmt"

	"github.com/onflow/cadence/ast"
	"github.com/onflow/cadence/common"
	"github.com/onflow/cadence/sema"
	"github.com/onflow/cadence/tools/analysis"
)

// sensitiveFunctionNames contains function names that should not have access(all) visibility.
// These functions manage assets or administrative privileges and should be
// protected by entitlements to prevent unauthorized access.
var sensitiveFunctionNames = map[string]bool{
	"withdraw": true,
	"deposit":  true,
	"mint":     true,
	"burn":     true,
	"destroy":  true,
}

var AccessAllSensitiveFunctionAnalyzer = (func() *analysis.Analyzer {

	return &analysis.Analyzer{
		Description: "Detects sensitive functions with 'access(all)' that should use entitlement-gated access",
		Run: func(pass *analysis.Pass) interface{} {

			program := pass.Program
			elaboration := program.Checker.Elaboration

			// checkComposite checks a single composite declaration and recurses into nested composites
			var checkComposite func(compositeDeclaration *ast.CompositeDeclaration)
			checkComposite = func(compositeDeclaration *ast.CompositeDeclaration) {

				kind := compositeDeclaration.CompositeKind

				// Recurse into nested composites regardless of kind,
				// because a contract (which we check) can contain a resource (which we also check)
				for _, nestedComposite := range compositeDeclaration.Members.Composites() {
					checkComposite(nestedComposite)
				}

				// Only check contracts and resources for sensitive functions
				if kind != common.CompositeKindContract &&
					kind != common.CompositeKindResource {

					return
				}

				compositeType := elaboration.CompositeDeclarationType(compositeDeclaration)
				if compositeType == nil {
					return
				}

				functionDeclarations := compositeDeclaration.Members.FunctionsByIdentifier()

				compositeType.Members.Foreach(func(memberName string, member *sema.Member) {
					// Only check functions
					if member.DeclarationKind != common.DeclarationKindFunction {
						return
					}

					// Only check access(all)
					if member.Access != sema.PrimitiveAccess(ast.AccessAll) {
						return
					}

					// Only check sensitive function names
					if !sensitiveFunctionNames[memberName] {
						return
					}

					functionDeclaration, ok := functionDeclarations[memberName]
					if !ok {
						return
					}

					pass.Report(
						analysis.Diagnostic{
							Location: program.Location,
							Range:    ast.NewRangeFromPositioned(nil, functionDeclaration),
							Category: SecurityCategory,
							Message: fmt.Sprintf(
								"sensitive function '%s' of %s '%s' has 'access(all)' visibility",
								memberName,
								compositeDeclaration.DeclarationKind().Name(),
								compositeType.QualifiedString(),
							),
							SecondaryMessage: "consider restricting access with an entitlement " +
								"to prevent unauthorized use",
						},
					)
				})
			}

			for _, compositeDeclaration := range pass.Program.Program.CompositeDeclarations() {
				checkComposite(compositeDeclaration)
			}

			return nil
		},
	}
})()

func init() {
	RegisterAnalyzer(
		"access-all-sensitive-function",
		AccessAllSensitiveFunctionAnalyzer,
	)
}
