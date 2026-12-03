//! A fixed-capacity list that lives on the stack.
//!
//! The request path collects path parameters, query parameters and context
//! headers into these, so mapping a request does not allocate a `Vec` for
//! each of them.

/// At most `N` items, stored inline.
#[derive(Debug)]
pub struct Bounded<T, const N: usize> {
    items: [Option<T>; N],
    len: usize,
}

impl<T, const N: usize> Default for Bounded<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T, const N: usize> Bounded<T, N> {
    /// An empty list.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            items: [const { None }; N],
            len: 0,
        }
    }

    /// Appends `item`, or gives it back if the list is full.
    ///
    /// # Errors
    ///
    /// The item itself, when `N` items are already stored.
    pub fn push(&mut self, item: T) -> Result<(), T> {
        if self.len == N {
            return Err(item);
        }
        self.items[self.len] = Some(item);
        self.len += 1;
        Ok(())
    }

    /// Removes every item.
    pub fn clear(&mut self) {
        for slot in &mut self.items[..self.len] {
            *slot = None;
        }
        self.len = 0;
    }

    /// The number of items.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the list is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The items in insertion (or sorted) order.
    pub fn iter(&self) -> impl Iterator<Item = &T> {
        self.items[..self.len].iter().flatten()
    }

    /// The item at `index`.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&T> {
        self.items.get(..self.len)?.get(index)?.as_ref()
    }

    /// Sorts the items in place with `compare`, without allocating.
    pub fn sort_by(&mut self, mut compare: impl FnMut(&T, &T) -> std::cmp::Ordering) {
        self.items[..self.len].sort_unstable_by(|a, b| match (a, b) {
            (Some(a), Some(b)) => compare(a, b),
            // Every slot below `len` is `Some`.
            _ => std::cmp::Ordering::Equal,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::Bounded;

    #[test]
    fn refuses_past_capacity_and_sorts() {
        let mut list: Bounded<u8, 3> = Bounded::new();
        assert!(list.is_empty());
        list.push(3).unwrap();
        list.push(1).unwrap();
        list.push(2).unwrap();
        assert_eq!(list.push(9), Err(9));
        list.sort_by(Ord::cmp);
        assert_eq!(list.iter().copied().collect::<Vec<_>>(), [1, 2, 3]);
        assert_eq!(list.get(1), Some(&2));
        assert_eq!(list.get(3), None);
        list.clear();
        assert_eq!(list.len(), 0);
    }
}
