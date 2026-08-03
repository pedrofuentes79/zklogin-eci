pragma circom 2.0.0;

// Step 1 — prove in0 != in1 by exhibiting the inverse of (in0 - in1).
template NonEqual() {
    signal input in0;
    signal input in1;
    signal inv;

    inv <-- 1 / (in0 - in1);
    inv * (in0 - in1) === 1;
}

// Step 2
// Given a column: ensure they're all non-equal 
template Distinct(n) {
    signal input in[n];
    component nonEqual[n][n];
    for (var i = 0; i < n; i++) {
        // j<i, since inequality is symmetric. 
        for (var j = 0; j < i; j++) {
            nonEqual[i][j] = NonEqual();
            nonEqual[i][j].in0 <== in[i];
            nonEqual[i][j].in1 <== in[j];
        }
    }
}

// Step 3
// Enforce that 0 <= in < 16
template Bits4() {
    signal input in;
    signal bits[4];
    var bitsum = 0;
    for (var i = 0; i < 4; i++) {
        bits[i] <-- (in >> i) & 1;
        bits[i] * (bits[i] - 1) === 0;
        bitsum = bitsum + 2 ** i * bits[i];
    }
    bitsum === in;
}

// Enforce that 1 <= in <= 9
template OneToNine() {
    signal input in;
    component lowerBound = Bits4();
    component upperBound = Bits4();
    lowerBound.in <== in - 1;
    upperBound.in <== in + 6;
}


template Sudoku(n) {
    // Box geometry. For n = 9 the
    // grid is tiled by 3x3 boxes, 9 cells each, 9 boxes total.
    var box_size       = 3;
    var cells_per_box  = box_size * box_size;
    var boxes_per_side = n \ box_size;
    var num_boxes      = boxes_per_side * boxes_per_side;

    // ensure that n is a multiple of 3. Otherwise we can't build the grids.
    assert(n % box_size == 0);

    // solution is a 2D array: indices are (row_i, col_i)
    signal input solution[n][n];
    // puzzle is the same, but a zero indicates a blank
    signal input puzzle[n][n];

    component distinct_cols[n];
    component distinct_rows[n];
    component inRange[n][n];
    // one Distinct per 3x3 box
    component distinct_boxes[num_boxes];

    for (var row_i = 0; row_i < n; row_i++) {
      for (var col_i = 0; col_i < n; col_i++) {
          // Constraint: Consistency with the original puzzle.
          // Two cases here
          // 1) P_{ij} = 0. If the puzzle has a 0 cell, there's no constraint. it ends up as 0 === 0 
          // 2) P_{ij}!= 0. We'd want P_{ij} = S_{ij} <=> P_{ij} - S_{ij} = 0. Since P_{ij} != 0, 
          // this expression evaluates to zero when the equality holds. 
          puzzle[row_i][col_i] * (puzzle[row_i][col_i] - solution[row_i][col_i]) === 0;

          // Constraint: range is valid
          inRange[row_i][col_i] = OneToNine();
          inRange[row_i][col_i].in <== solution[row_i][col_i];

          // Constraint: ensures this column has all different elements. 
          if (row_i == 0) {
              distinct_cols[col_i] = Distinct(n);
          }
          distinct_cols[col_i].in[row_i] <== solution[row_i][col_i];

          // Constraint (exercise 1): ensures this row has all different elements
          if (col_i == 0) {
              distinct_rows[row_i] = Distinct(n);
          }
          distinct_rows[row_i].in[col_i] <== solution[row_i][col_i];

      }
    }

  // Constraint (exercise 2): ensures each 3x3 box has all different elements.
  for (var box_i = 0; box_i < num_boxes; box_i++) {
      distinct_boxes[box_i] = Distinct(cells_per_box);

      // get the starting indexes for each cell, based on the box number. 
      // `\` is integer division; `/` would be field division.
      var row0 = (box_i \ boxes_per_side) * box_size;
      var col0 = (box_i % boxes_per_side) * box_size;

      // iterate over the box, and add the values to the distinct array
      for (var r = 0; r < box_size; r++) {
          for (var c = 0; c < box_size; c++) {
              distinct_boxes[box_i].in[r * box_size + c] <== solution[row0 + r][col0 + c];
          }
      }
  }
}


component main {public[puzzle]} = Sudoku(9);
